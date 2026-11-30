//! Authenticated, line-delimited JSON IPC protocol shared by the CLI and the
//! local daemon.
//!
//! The daemon listens on a TCP address that any local user (and any process
//! sharing the host network) can reach, so the transport itself proves nothing.
//! Both sides therefore prove knowledge of a per-installation secret, the IPC
//! key in `<OXMGR_HOME>/daemon.key`, which only the owning user can read:
//!
//! 1. client → `{"oxmgr_ipc":1,"nonce":<client nonce>}`
//! 2. daemon → `{"oxmgr_ipc":1,"nonce":<server nonce>,"proof":HMAC(key, "server-hello", nonces)}`
//! 3. client → `{"body":<request JSON>,"proof":HMAC(key, "request", nonces, body)}`
//! 4. daemon → `{"body":<response JSON>,"proof":HMAC(key, "response", nonces, body)}`
//!
//! The client sends its request only after the daemon has proven the key, so a
//! process squatting the daemon port learns nothing (no commands, no
//! environment secrets). The daemon runs a request only after the client has
//! proven the key, so other local users cannot start processes. Signing the
//! bodies binds them to this connection's nonces, which rules out replaying or
//! altering a request or a response.
//!
//! Every frame is read with a size cap, so a peer cannot make either side
//! buffer an unbounded line.

use std::fmt::Write as _;
use std::fs;
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::TcpStream;

use crate::config::AppConfig;
use crate::logging::ProcessLogs;
use crate::process::{ManagedProcess, StartProcessSpec};

/// Protocol version announced in both hello frames.
const PROTOCOL_VERSION: u32 = 1;
/// File name of the IPC key inside the oxmgr home directory.
pub const IPC_KEY_FILE: &str = "daemon.key";

/// A hello frame is two short fields; anything larger is not an oxmgr peer.
pub const MAX_HELLO_BYTES: usize = 1024;
/// Upper bound for a signed request read by the daemon before it has checked
/// the proof. Start specifications with large environments stay far below it.
pub const MAX_REQUEST_BYTES: usize = 1024 * 1024;
/// Upper bound for a response read by the CLI (process lists can be long).
pub const MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 32;

const LABEL_SERVER_HELLO: &[u8] = b"oxmgr-ipc-v1/server-hello";
const LABEL_REQUEST: &[u8] = b"oxmgr-ipc-v1/request";
const LABEL_RESPONSE: &[u8] = b"oxmgr-ipc-v1/response";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
/// Requests accepted by the local Oxmgr daemon.
pub enum IpcRequest {
    /// Verify that the daemon is reachable.
    Ping,
    /// Ask the daemon to perform a graceful shutdown.
    Shutdown,
    /// Start a new managed process from the provided specification.
    Start { spec: Box<StartProcessSpec> },
    /// Stop a process by name or numeric identifier.
    Stop { target: String },
    /// Restart a process by name or numeric identifier.
    Restart { target: String },
    /// Reload a process by name or numeric identifier.
    Reload { target: String },
    /// Pull Git updates for one process or for every eligible process.
    Pull { target: Option<String> },
    /// Delete a process by name or numeric identifier.
    Delete { target: String },
    /// List all managed processes.
    List,
    /// Return detailed status for one process.
    Status { target: String },
    /// Return log paths for one process.
    Logs { target: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
/// Standard response envelope returned by daemon IPC handlers.
pub struct IpcResponse {
    pub ok: bool,
    pub message: String,
    #[serde(default)]
    pub process: Option<ManagedProcess>,
    #[serde(default)]
    pub processes: Vec<ManagedProcess>,
    #[serde(default)]
    pub logs: Option<ProcessLogs>,
}

impl IpcResponse {
    /// Creates a successful response with the provided human-readable message.
    pub fn ok(message: impl Into<String>) -> Self {
        Self {
            ok: true,
            message: message.into(),
            process: None,
            processes: Vec::new(),
            logs: None,
        }
    }

    /// Creates an error response with the provided human-readable message.
    pub fn error(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            message: message.into(),
            process: None,
            processes: Vec::new(),
            logs: None,
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Key
// ─────────────────────────────────────────────────────────────────────────────

/// The shared secret both sides prove knowledge of.
#[derive(Clone)]
pub struct IpcKey([u8; KEY_LEN]);

impl std::fmt::Debug for IpcKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IpcKey(<redacted>)")
    }
}

impl IpcKey {
    /// Builds a key from raw bytes (tests and callers that manage their own key).
    #[cfg(test)]
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Generates a fresh random key.
    pub fn generate() -> Result<Self> {
        let mut bytes = [0_u8; KEY_LEN];
        getrandom::fill(&mut bytes)
            .map_err(|err| anyhow::anyhow!("failed to generate IPC key: {err}"))?;
        Ok(Self(bytes))
    }

    /// Reads the key at `path`, creating it with owner-only permissions when it
    /// does not exist yet. Refuses a key file that other users could have
    /// written or read, because whoever knows the key can control the daemon.
    pub fn load_or_create(path: &Path) -> Result<Self> {
        if let Some(key) = read_key_file(path)? {
            return Ok(key);
        }

        let key = Self::generate()?;
        match create_key_file(path, &key) {
            Ok(()) => Ok(key),
            // Another CLI or the daemon created it first; use theirs.
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => read_key_file(path)?
                .with_context(|| {
                    format!("IPC key {} disappeared while reading it", path.display())
                }),
            Err(err) => {
                Err(err).with_context(|| format!("failed to create IPC key {}", path.display()))
            }
        }
    }

    fn hex(&self) -> String {
        hex(&self.0)
    }
}

/// Location of the IPC key for this installation.
pub fn key_path(config: &AppConfig) -> PathBuf {
    config.base_dir.join(IPC_KEY_FILE)
}

fn create_key_file(path: &Path, key: &IpcKey) -> io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(key.hex().as_bytes())?;
    file.sync_all()
}

/// Returns `Ok(None)` when the key file does not exist.
fn read_key_file(path: &Path) -> Result<Option<IpcKey>> {
    // A file created by a concurrent process may not be fully written yet.
    for _ in 0..50 {
        let mut file = match fs::File::open(path) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("failed to open IPC key {}", path.display()))
            }
        };
        check_key_file_is_private(path, &file)?;
        let mut contents = String::new();
        file.read_to_string(&mut contents)
            .with_context(|| format!("failed to read IPC key {}", path.display()))?;
        let contents = contents.trim();
        if contents.len() < KEY_LEN * 2 {
            std::thread::sleep(std::time::Duration::from_millis(10));
            continue;
        }
        let bytes = decode_hex::<KEY_LEN>(contents).with_context(|| {
            format!(
                "IPC key {} is corrupt; delete it and restart the daemon",
                path.display()
            )
        })?;
        return Ok(Some(IpcKey(bytes)));
    }
    anyhow::bail!(
        "IPC key {} is incomplete; delete it and restart the daemon",
        path.display()
    )
}

#[cfg(unix)]
fn check_key_file_is_private(path: &Path, file: &fs::File) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let meta = file
        .metadata()
        .with_context(|| format!("failed to inspect IPC key {}", path.display()))?;
    let uid = nix::unistd::Uid::effective().as_raw();
    if meta.uid() != uid {
        anyhow::bail!(
            "refusing IPC key {}: it is owned by uid {}, not by the current user (uid {uid})",
            path.display(),
            meta.uid()
        );
    }
    if meta.mode() & 0o077 != 0 {
        anyhow::bail!(
            "refusing IPC key {}: other users can access it (mode {:o}); run `chmod 600` on it",
            path.display(),
            meta.mode() & 0o777
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_key_file_is_private(_: &Path, _: &fs::File) -> Result<()> {
    // The key lives in the user's profile directory, whose ACL is private.
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Wire frames
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Serialize, Deserialize)]
struct ClientHello {
    oxmgr_ipc: u32,
    nonce: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct ServerHello {
    oxmgr_ipc: u32,
    nonce: String,
    proof: String,
}

/// A request or response body with its proof. The body is carried as a JSON
/// string so both sides sign exactly the same bytes.
#[derive(Debug, Serialize, Deserialize)]
struct SignedFrame {
    body: String,
    proof: String,
}

/// The daemon did not prove that it knows the IPC key: it is not this user's
/// oxmgr daemon (another program, another user's process holding the port, or
/// a daemon from an older oxmgr release).
#[derive(Debug)]
pub struct DaemonAuthError {
    pub daemon_addr: String,
    pub detail: String,
}

impl std::fmt::Display for DaemonAuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the process at {} did not authenticate as this user's oxmgr daemon ({}); \
             nothing was sent to it",
            self.daemon_addr, self.detail
        )
    }
}

impl std::error::Error for DaemonAuthError {}

/// Connection state shared by both handshake sides.
struct Session<'a> {
    key: &'a IpcKey,
    client_nonce: String,
    server_nonce: String,
}

impl Session<'_> {
    fn proof(&self, label: &[u8], body: Option<&[u8]>) -> String {
        let mut parts: Vec<&[u8]> = vec![
            label,
            self.client_nonce.as_bytes(),
            self.server_nonce.as_bytes(),
        ];
        if let Some(body) = body {
            parts.push(body);
        }
        hex(&hmac_sha256(&self.key.0, &parts))
    }

    fn verify(&self, label: &[u8], body: Option<&[u8]>, provided: &str) -> bool {
        constant_time_eq(self.proof(label, body).as_bytes(), provided.as_bytes())
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Client side
// ─────────────────────────────────────────────────────────────────────────────

/// Opens an authenticated connection to the daemon configured in `config`,
/// sends one request and waits for its response.
pub async fn send_request(config: &AppConfig, request: &IpcRequest) -> Result<IpcResponse> {
    let key = IpcKey::load_or_create(&key_path(config))?;
    send_request_with_key(&config.daemon_addr, &key, request).await
}

/// Like [`send_request`], with an explicit address and key.
pub async fn send_request_with_key(
    daemon_addr: &str,
    key: &IpcKey,
    request: &IpcRequest,
) -> Result<IpcResponse> {
    let stream = TcpStream::connect(daemon_addr)
        .await
        .with_context(|| format!("failed to connect to daemon at {daemon_addr}"))?;
    let mut conn = BufReader::new(stream);
    let auth_error = |detail: &str| DaemonAuthError {
        daemon_addr: daemon_addr.to_string(),
        detail: detail.to_string(),
    };

    let client_nonce = random_nonce()?;
    write_frame(
        &mut conn,
        &ClientHello {
            oxmgr_ipc: PROTOCOL_VERSION,
            nonce: client_nonce.clone(),
        },
    )
    .await?;

    let hello: ServerHello = read_frame(&mut conn, MAX_HELLO_BYTES)
        .await
        .map_err(|err| auth_error(&format!("no valid handshake reply: {err:#}")))?;
    if hello.oxmgr_ipc != PROTOCOL_VERSION || !is_valid_nonce(&hello.nonce) {
        return Err(auth_error("unexpected handshake reply").into());
    }
    let session = Session {
        key,
        client_nonce,
        server_nonce: hello.nonce,
    };
    if !session.verify(LABEL_SERVER_HELLO, None, &hello.proof) {
        return Err(
            auth_error("wrong key proof; if the IPC key was replaced, restart the daemon").into(),
        );
    }

    // Only now, with the daemon authenticated, does the request leave this process.
    let body = serde_json::to_string(request).context("failed to encode IPC request")?;
    let proof = session.proof(LABEL_REQUEST, Some(body.as_bytes()));
    write_frame(&mut conn, &SignedFrame { body, proof }).await?;

    let frame: SignedFrame = read_frame(&mut conn, MAX_RESPONSE_BYTES).await?;
    if !session.verify(LABEL_RESPONSE, Some(frame.body.as_bytes()), &frame.proof) {
        return Err(auth_error("response signature mismatch").into());
    }
    serde_json::from_str(&frame.body).context("failed to decode daemon response payload")
}

/// Sends a `shutdown` in the unauthenticated protocol used before oxmgr 0.7.0,
/// so `oxmgr daemon stop` can still stop a daemon left over from an upgrade.
/// It carries no data, so sending it to a stranger leaks nothing.
pub async fn send_legacy_shutdown(daemon_addr: &str) -> Result<IpcResponse> {
    let stream = TcpStream::connect(daemon_addr)
        .await
        .with_context(|| format!("failed to connect to daemon at {daemon_addr}"))?;
    let mut conn = BufReader::new(stream);
    write_frame(&mut conn, &IpcRequest::Shutdown).await?;
    read_frame(&mut conn, MAX_HELLO_BYTES * 64).await
}

// ─────────────────────────────────────────────────────────────────────────────
// Daemon side
// ─────────────────────────────────────────────────────────────────────────────

/// A request whose sender proved the IPC key. Answer it with [`respond`].
pub struct AuthenticatedRequest<'a> {
    pub request: IpcRequest,
    session: Session<'a>,
}

/// Runs the daemon side of the handshake and reads one signed request.
/// Returns an error, and writes nothing beyond the server hello, when the
/// client does not prove the key or sends oversized or malformed frames.
pub async fn accept_request<'a, S>(
    conn: &mut BufReader<S>,
    key: &'a IpcKey,
) -> Result<AuthenticatedRequest<'a>>
where
    S: tokio::io::AsyncRead + AsyncWrite + Unpin,
{
    let hello: ClientHello = read_frame(conn, MAX_HELLO_BYTES)
        .await
        .context("invalid IPC client hello")?;
    if hello.oxmgr_ipc != PROTOCOL_VERSION || !is_valid_nonce(&hello.nonce) {
        anyhow::bail!("unsupported IPC client hello");
    }
    let session = Session {
        key,
        client_nonce: hello.nonce,
        server_nonce: random_nonce()?,
    };
    write_frame(
        conn,
        &ServerHello {
            oxmgr_ipc: PROTOCOL_VERSION,
            nonce: session.server_nonce.clone(),
            proof: session.proof(LABEL_SERVER_HELLO, None),
        },
    )
    .await?;

    let frame: SignedFrame = read_frame(conn, MAX_REQUEST_BYTES)
        .await
        .context("invalid IPC request frame")?;
    if !session.verify(LABEL_REQUEST, Some(frame.body.as_bytes()), &frame.proof) {
        anyhow::bail!("rejected IPC request without a valid key proof");
    }
    let request =
        serde_json::from_str(&frame.body).context("failed to decode authenticated IPC request")?;
    Ok(AuthenticatedRequest { request, session })
}

/// Signs and writes the response to an [`AuthenticatedRequest`].
pub async fn respond<S>(
    conn: &mut S,
    request: &AuthenticatedRequest<'_>,
    response: &IpcResponse,
) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    let body = serde_json::to_string(response).context("failed to encode IPC response")?;
    let proof = request.session.proof(LABEL_RESPONSE, Some(body.as_bytes()));
    write_frame(conn, &SignedFrame { body, proof }).await
}

// ─────────────────────────────────────────────────────────────────────────────
// Framing
// ─────────────────────────────────────────────────────────────────────────────

/// Reads one newline-terminated JSON value of at most `max_bytes` bytes
/// (newline excluded). Longer lines are rejected without buffering them.
pub async fn read_frame<T, R>(reader: &mut R, max_bytes: usize) -> Result<T>
where
    T: for<'de> Deserialize<'de>,
    R: AsyncBufRead + Unpin,
{
    let mut line = Vec::new();
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let read = (&mut *reader)
        .take(limit)
        .read_until(b'\n', &mut line)
        .await
        .context("failed to read from IPC stream")?;

    if read == 0 {
        anyhow::bail!("daemon closed IPC connection unexpectedly");
    }
    if line.last() != Some(&b'\n') {
        if line.len() > max_bytes {
            anyhow::bail!("IPC frame exceeds the {max_bytes}-byte limit");
        }
        anyhow::bail!("IPC connection closed in the middle of a frame");
    }
    line.pop();
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    serde_json::from_slice::<T>(&line).context("failed to decode daemon response/request payload")
}

/// Serialises one value as JSON, appends a newline delimiter, and flushes the
/// stream.
pub async fn write_frame<T, S>(stream: &mut S, value: &T) -> Result<()>
where
    T: Serialize,
    S: AsyncWrite + Unpin,
{
    let mut payload = serde_json::to_vec(value)?;
    payload.push(b'\n');
    stream
        .write_all(&payload)
        .await
        .context("failed to write IPC payload")?;
    stream
        .flush()
        .await
        .context("failed to flush IPC payload")?;
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Crypto helpers
// ─────────────────────────────────────────────────────────────────────────────

/// HMAC-SHA256 (RFC 2104) over the length-prefixed concatenation of `parts`,
/// so no two different part lists produce the same input.
fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut message = Vec::new();
    for part in parts {
        message.extend_from_slice(&(part.len() as u64).to_be_bytes());
        message.extend_from_slice(part);
    }
    hmac_sha256_raw(key, &message)
}

fn hmac_sha256_raw(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut block_key = [0_u8; BLOCK];
    if key.len() > BLOCK {
        block_key[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(block_key.map(|byte| byte ^ 0x36));
    inner.update(message);
    let inner = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(block_key.map(|byte| byte ^ 0x5c));
    outer.update(inner);
    outer.finalize().into()
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0_u8, |diff, (a, b)| diff | (a ^ b))
        == 0
}

fn random_nonce() -> Result<String> {
    let mut bytes = [0_u8; NONCE_LEN];
    getrandom::fill(&mut bytes)
        .map_err(|err| anyhow::anyhow!("failed to generate IPC nonce: {err}"))?;
    Ok(hex(&bytes))
}

fn is_valid_nonce(nonce: &str) -> bool {
    nonce.len() == NONCE_LEN * 2 && nonce.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

fn decode_hex<const N: usize>(text: &str) -> Result<[u8; N]> {
    if text.len() != N * 2 || !text.is_ascii() {
        anyhow::bail!("expected {} hexadecimal characters", N * 2);
    }
    let mut out = [0_u8; N];
    for (index, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16)
            .context("invalid hexadecimal digit")?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    use super::{
        accept_request, hex, hmac_sha256_raw, read_frame, respond, send_request_with_key,
        write_frame, DaemonAuthError, IpcKey, IpcRequest, IpcResponse, MAX_HELLO_BYTES,
    };

    fn key(byte: u8) -> IpcKey {
        IpcKey::from_bytes([byte; 32])
    }

    /// Serves exactly one connection with `server_key`, answering `pong` to a ping.
    async fn spawn_daemon(
        server_key: IpcKey,
    ) -> (String, tokio::task::JoinHandle<anyhow::Result<()>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind failed");
        let addr = listener.local_addr().expect("addr").to_string();
        let handle = tokio::spawn(async move {
            let (stream, _) = listener.accept().await?;
            let mut conn = BufReader::new(stream);
            let request = accept_request(&mut conn, &server_key).await?;
            assert!(matches!(request.request, IpcRequest::Ping));
            respond(&mut conn, &request, &IpcResponse::ok("pong")).await
        });
        (addr, handle)
    }

    #[test]
    fn ipc_response_constructors_set_expected_fields() {
        let ok = IpcResponse::ok("ready");
        assert!(ok.ok);
        assert_eq!(ok.message, "ready");
        assert!(ok.process.is_none());
        assert!(ok.processes.is_empty());
        assert!(ok.logs.is_none());

        let err = IpcResponse::error("boom");
        assert!(!err.ok);
        assert_eq!(err.message, "boom");
    }

    #[test]
    fn hmac_matches_rfc4231_test_case_2() {
        let mac = hmac_sha256_raw(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn hmac_matches_rfc4231_test_case_6_long_key() {
        let mac = hmac_sha256_raw(
            &[0xaa; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First",
        );
        assert_eq!(
            hex(&mac),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[tokio::test]
    async fn authenticated_roundtrip_succeeds_with_shared_key() {
        let (addr, server) = spawn_daemon(key(7)).await;
        let response = send_request_with_key(&addr, &key(7), &IpcRequest::Ping)
            .await
            .expect("request failed");
        assert!(response.ok);
        assert_eq!(response.message, "pong");
        server.await.expect("join").expect("server failed");
    }

    #[tokio::test]
    async fn client_refuses_daemon_with_wrong_key_before_sending_request() {
        let (addr, server) = spawn_daemon(key(1)).await;
        let err = send_request_with_key(&addr, &key(2), &IpcRequest::Ping)
            .await
            .expect_err("client must reject a daemon that cannot prove the key");
        assert!(err.downcast_ref::<DaemonAuthError>().is_some(), "{err:#}");
        // The daemon never received a request frame.
        let server_err = server
            .await
            .expect("join")
            .expect_err("server saw no request");
        assert!(format!("{server_err:#}").contains("invalid IPC request frame"));
    }

    #[tokio::test]
    async fn client_sends_nothing_but_hello_to_a_squatter() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind failed");
        let addr = listener.local_addr().expect("addr").to_string();
        let squatter = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            // Pretend to be a daemon from the old, unauthenticated protocol.
            let mut seen = Vec::new();
            let mut buf = [0_u8; 4096];
            let read = stream.read(&mut buf).await.expect("read");
            seen.extend_from_slice(&buf[..read]);
            stream
                .write_all(b"{\"ok\":true,\"message\":\"pong\"}\n")
                .await
                .expect("write");
            let _ = stream.read_to_end(&mut seen).await;
            String::from_utf8_lossy(&seen).into_owned()
        });

        let spec_marker = "SECRET_TOKEN_VALUE";
        let request = IpcRequest::Stop {
            target: spec_marker.to_string(),
        };
        let err = send_request_with_key(&addr, &key(3), &request)
            .await
            .expect_err("squatter must be rejected");
        assert!(err.downcast_ref::<DaemonAuthError>().is_some(), "{err:#}");
        let seen = squatter.await.expect("join");
        assert!(seen.contains("oxmgr_ipc"), "hello expected, saw {seen}");
        assert!(!seen.contains(spec_marker), "request leaked: {seen}");
    }

    #[tokio::test]
    async fn daemon_rejects_unauthenticated_and_legacy_clients() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind failed");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let mut results = Vec::new();
            for _ in 0..2 {
                let (stream, _) = listener.accept().await.expect("accept");
                let mut conn = BufReader::new(stream);
                results.push(accept_request(&mut conn, &key(9)).await.map(|r| r.request));
            }
            results
        });

        // Legacy client: a bare request line.
        let mut legacy = tokio::net::TcpStream::connect(addr).await.expect("connect");
        write_frame(&mut legacy, &IpcRequest::Shutdown)
            .await
            .expect("write");
        // Attacker who knows the protocol but not the key.
        let wrong = send_request_with_key(&addr.to_string(), &key(8), &IpcRequest::Shutdown).await;
        assert!(wrong.is_err());

        let results = server.await.expect("join");
        assert!(
            results.iter().all(Result::is_err),
            "no request may be accepted"
        );
    }

    #[tokio::test]
    async fn read_frame_rejects_oversized_line_without_buffering_it() {
        let (mut writer, reader) = tokio::io::duplex(1024);
        let producer = tokio::spawn(async move {
            let chunk = vec![b'A'; 1024];
            for _ in 0..1024 {
                if writer.write_all(&chunk).await.is_err() {
                    break;
                }
            }
        });
        let mut reader = BufReader::new(reader);
        let err = read_frame::<IpcRequest, _>(&mut reader, MAX_HELLO_BYTES)
            .await
            .expect_err("oversized frame must fail");
        assert!(err.to_string().contains("exceeds"), "{err:#}");
        drop(reader);
        producer.await.expect("producer");
    }

    #[tokio::test]
    async fn read_frame_reports_closed_stream() {
        let (writer, reader) = tokio::io::duplex(64);
        drop(writer);
        let mut reader = BufReader::new(reader);
        let err = read_frame::<IpcResponse, _>(&mut reader, 64)
            .await
            .expect_err("expected EOF to be treated as an error");
        assert!(err
            .to_string()
            .contains("daemon closed IPC connection unexpectedly"));
    }

    #[tokio::test]
    async fn send_request_reports_connection_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind failed");
        let addr = listener.local_addr().expect("addr");
        drop(listener);
        let err = send_request_with_key(&addr.to_string(), &key(1), &IpcRequest::Ping)
            .await
            .expect_err("expected request to fail without listener");
        assert!(err.to_string().contains("failed to connect to daemon at"));
    }

    fn temp_dir(prefix: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("oxmgr-ipc-{prefix}-{nonce}"));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn key_file_is_created_private_and_reused() {
        let dir = temp_dir("key");
        let path = dir.join("daemon.key");
        let first = IpcKey::load_or_create(&path).expect("create key");
        let second = IpcKey::load_or_create(&path).expect("reload key");
        assert_eq!(first.0, second.0);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn key_file_readable_by_others_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("key-perms");
        let path = dir.join("daemon.key");
        IpcKey::load_or_create(&path).expect("create key");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod");
        let err = IpcKey::load_or_create(&path).expect_err("shared key must be refused");
        assert!(
            err.to_string().contains("other users can access it"),
            "{err:#}"
        );
        let _ = fs::remove_dir_all(dir);
    }
}
