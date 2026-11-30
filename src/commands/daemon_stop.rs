use anyhow::Result;

use crate::config::AppConfig;
use crate::ipc::{send_legacy_shutdown, send_request, DaemonAuthError, IpcRequest};

use super::common::expect_ok;

pub(crate) async fn run(config: &AppConfig) -> Result<()> {
    match send_request(config, &IpcRequest::Shutdown).await {
        Ok(response) => {
            let response = expect_ok(response)?;
            println!("{}", response.message);
        }
        Err(err) if err.downcast_ref::<DaemonAuthError>().is_some() => {
            // Something answers but does not know this installation's IPC key.
            // A daemon from oxmgr 0.6 or older speaks the unauthenticated
            // protocol; a bare shutdown carries no data, so it is safe to try.
            match send_legacy_shutdown(&config.daemon_addr).await {
                Ok(response) if response.ok => {
                    println!("{} (daemon from an older oxmgr release)", response.message);
                }
                _ => {
                    eprintln!("{err}");
                    anyhow::bail!(
                        "could not stop the process at {}: it is not an oxmgr daemon of this user",
                        config.daemon_addr
                    );
                }
            }
        }
        Err(_) => {
            println!("Daemon is not running.");
        }
    }

    Ok(())
}
