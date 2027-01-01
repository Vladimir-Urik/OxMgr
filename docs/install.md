# Installation Guide

This guide covers all supported installation paths for Oxmgr.

## Supported Platforms

- Linux
- macOS
- Windows

## Package Manager Install

### npm

```bash
npm install -g oxmgr
```

### yarn

```bash
yarn global add oxmgr
```

### Homebrew

```bash
brew tap empellio/homebrew-tap
brew install oxmgr
```

### Scoop

```powershell
scoop bucket add oxmgr https://github.com/empellio/scoop-bucket
scoop install oxmgr/oxmgr
```

Windows package-manager channels are currently `Scoop` and `npm`.

### AUR (Arch Linux)

```bash
yay -S oxmgr-bin
```

The `oxmgr-bin` package uses the published Linux musl release artifact for broader compatibility across distributions.

### APT (Debian/Ubuntu)

The repository metadata is signed. Install the archive key and reference it with `signed-by`:

```bash
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://vladimir-urik.github.io/OxMgr/apt/keyrings/oxmgr-archive-keyring.gpg \
  | sudo tee /etc/apt/keyrings/oxmgr-archive-keyring.gpg >/dev/null
echo "deb [signed-by=/etc/apt/keyrings/oxmgr-archive-keyring.gpg] https://vladimir-urik.github.io/OxMgr/apt stable main" \
  | sudo tee /etc/apt/sources.list.d/oxmgr.list
sudo apt update
sudo apt install oxmgr
```

The published `.deb` packages ship the Linux musl binary to avoid newer glibc runtime requirements on older distributions.

If you previously added the repository with `[trusted=yes]`, `apt update` warns with `NO_PUBKEY 99A20442326A95A6`. Replace the source line with the signed setup above.

### Nix

Oxmgr is available in `nixpkgs` (`nixpkgs-unstable`):

```bash
# Run directly without installing
nix run nixpkgs#oxmgr

# Or open a temporary shell with oxmgr
nix-shell -p oxmgr

# Install to your user profile
nix profile install nixpkgs#oxmgr
```

Declaratively on NixOS (`configuration.nix`):

```nix
environment.systemPackages = [ pkgs.oxmgr ];
```

or with Home Manager (`home.nix`):

```nix
home.packages = [ pkgs.oxmgr ];
```

To build the latest `master` directly from the included flake instead:

```bash
# Run directly without installing
nix run github:Vladimir-Urik/OxMgr

# Install to your user profile
nix profile install github:Vladimir-Urik/OxMgr
```

Or add it to your `flake.nix`:

```nix
{
  inputs = {
    oxmgr.url = "github:Vladimir-Urik/OxMgr";
  };
}
```

and add `inputs.oxmgr.packages.${pkgs.stdenv.hostPlatform.system}.default` to `environment.systemPackages` (NixOS) or `home.packages` (Home Manager).

## Install From Source

```bash
git clone https://github.com/Vladimir-Urik/OxMgr.git
cd OxMgr
cargo build --release
./target/release/oxmgr --help
```

## Post-Install Setup

### Validate configuration

```bash
oxmgr validate ./oxfile.toml --env prod
```

### Apply desired config

```bash
oxmgr apply ./oxfile.toml --env prod
```

### Install as system service

Oxmgr supports direct service management:

```bash
oxmgr service install --system auto
oxmgr service status --system auto
oxmgr service uninstall --system auto
```

`--system auto` resolves to:

- `systemd` on Linux
- `launchd` on macOS
- `task-scheduler` on Windows

On Linux the service belongs to your user. `oxmgr service install` enables lingering
(`loginctl enable-linger`), so it starts at boot and keeps running after you log out, and it also
works without a login session of that user (after `su`, for example). If it may not enable
lingering itself, it prints the `sudo loginctl enable-linger <uid>` command to run first.

## Verify Runtime

```bash
oxmgr list
oxmgr status <name>
oxmgr logs <name> -f
```

Foreground/container verification:

```bash
oxmgr runtime ./oxfile.toml
# or PM2 ecosystem file
oxmgr runtime ./ecosystem.config.js
```

## Optional Environment Variables

- `OXMGR_HOME`: custom Oxmgr data directory
- `OXMGR_DAEMON_ADDR`: custom daemon address (`host:port`)
- `OXMGR_API_ADDR`: custom daemon HTTP API address (`host:port`)
- `OXMGR_LOG_MAX_SIZE_MB`: log rotation size threshold
- `OXMGR_LOG_MAX_FILES`: number of rotated files to retain
- `OXMGR_LOG_MAX_DAYS`: rotated log retention period

The CLI and the daemon authenticate each other with a key stored in
`<OXMGR_HOME>/daemon.key` (created on first use, mode `0600`). Any local user
can reach the daemon's TCP port, so keep the key private: oxmgr refuses a key
file that other users can read or write. Deleting the key takes effect after
the daemon restarts.

## Upgrade

- Package manager installs: use your package manager's upgrade command.
- Source installs: pull latest changes and rebuild.
- Upgrading from 0.6 or older: run `oxmgr daemon stop` once, because the IPC
  protocol changed in 0.7 and the new CLI cannot talk to the old daemon. The
  next command starts the new daemon (or restart the `oxmgr` service).

## Uninstall

1. Remove service:

```bash
oxmgr service uninstall --system auto
```

2. Remove package/binary via package manager or manually.

3. Optional cleanup of local state:

- Linux/macOS: `~/.local/share/oxmgr`
- Windows: `%LOCALAPPDATA%\\oxmgr`
