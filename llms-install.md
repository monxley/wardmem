# Install wardmem for Cline

## 1. Download the release (recommended)

From [wardmem v0.8.0](https://github.com/monxley/wardmem/releases/tag/v0.8.0), download `SHA256SUMS` and **one** binary into an empty folder. Open a terminal there.

| System | Binary |
| --- | --- |
| Linux x86_64, GNU with GLIBC 2.34 or newer | `wardmem-linux-x86_64` |
| Linux x86_64, Alpine or older GLIBC | `wardmem-linux-x86_64-musl` |
| Linux ARM64 | `wardmem-linux-aarch64` |
| macOS Apple silicon | `wardmem-macos-arm64` |
| macOS Intel | `wardmem-macos-x86_64` |
| Windows x86_64 | `wardmem-windows-x86_64.exe` |

For example, on Linux or macOS (replace `asset` with the file for your system):

```sh
asset=wardmem-linux-x86_64
curl -fsSLO "https://github.com/monxley/wardmem/releases/download/v0.8.0/$asset"
curl -fsSLO "https://github.com/monxley/wardmem/releases/download/v0.8.0/SHA256SUMS"
```

On Windows PowerShell:

```powershell
Invoke-WebRequest "https://github.com/monxley/wardmem/releases/download/v0.8.0/wardmem-windows-x86_64.exe" -OutFile wardmem-windows-x86_64.exe
Invoke-WebRequest "https://github.com/monxley/wardmem/releases/download/v0.8.0/SHA256SUMS" -OutFile SHA256SUMS
```

## 2. Verify and install

Stop on any error. If verification fails, download both files again before retrying.

### Linux and macOS

Set `asset` to the exact filename from the table. The subshell stops before installation if the checksum entry is missing or the digest differs.

```sh
asset=wardmem-linux-x86_64
(
  grep -E "^[[:xdigit:]]{64} [ *]${asset}$" SHA256SUMS > selected.sha256 || exit 1
  case "$(uname -s)" in
    Linux) sha256sum -c selected.sha256 || exit 1 ;;
    Darwin) shasum -a 256 -c selected.sha256 || exit 1 ;;
    *) exit 1 ;;
  esac
  chmod +x "$asset" &&
  mkdir -p "$HOME/.local/bin" &&
  mv "$asset" "$HOME/.local/bin/wardmem" &&
  "$HOME/.local/bin/wardmem" --version
) && export PATH="$HOME/.local/bin:$PATH"
```

Add `export PATH="$HOME/.local/bin:$PATH"` to your shell startup file for future sessions.

### Windows PowerShell

```powershell
& {
  $ErrorActionPreference = 'Stop'
  $asset = 'wardmem-windows-x86_64.exe'
  $entry = @(Get-Content SHA256SUMS | Where-Object {
    $_ -cmatch '^[0-9a-fA-F]{64} [ *]wardmem-windows-x86_64\.exe$'
  })
  if ($entry.Count -ne 1) { throw 'Expected one checksum entry' }
  if ((Get-FileHash $asset -Algorithm SHA256).Hash -ne $entry[0].Substring(0,64)) {
    throw 'Checksum mismatch'
  }
  $bin = Join-Path $HOME '.local\bin'
  New-Item -ItemType Directory -Force -Path $bin | Out-Null
  Move-Item $asset (Join-Path $bin 'wardmem.exe') -Force
  $path = [Environment]::GetEnvironmentVariable('Path', 'User')
  if ($bin -notin ($path -split ';')) {
    [Environment]::SetEnvironmentVariable('Path', "$bin;$path", 'User')
  }
  $env:Path = "$bin;$env:Path"
  wardmem --version
}
```

### Alternatives to steps 1 and 2

To build from source with Git and Rust 1.89+, run

```sh
cargo install --git https://github.com/monxley/wardmem --tag v0.8.0 --locked
```

That git install, like `cargo install wardmem --locked`, builds the default `core` feature set: local vault, stdio MCP, roles, quarantine, audit, and FTS. GitHub Release binaries are built with `--all-features`. Check that `wardmem --version` reports `wardmem 0.8.0`.

## 3. Configure Cline

- **Extension** — Cline panel > MCP Servers > Configure > Configure MCP Servers
- **Cline CLI** — open `~/.cline/data/settings/cline_mcp_settings.json`

Merge the `wardmem` entry into the existing `mcpServers` object in `cline_mcp_settings.json`. Preserve all other servers and settings. Replace the example paths with absolute paths for your account.

```json
{
  "mcpServers": {
    "wardmem": {
      "command": "/home/you/.local/bin/wardmem",
      "args": [
        "serve",
        "--vault", "/home/you/.wardmem/vault",
        "--data-dir", "/home/you/.wardmem/data",
        "--transport", "stdio"
      ],
      "disabled": false,
      "autoApprove": []
    }
  }
}
```

On macOS use `/Users/you` as the home directory. On Windows use `C:/Users/you/.local/bin/wardmem.exe` and `C:/Users/you/.wardmem/` for the vault and data parent. For Cargo installs, the executable is normally in `.cargo/bin` under your home directory.

Save and reconnect in Cline. Without a token, stdio starts as **Agent**. Its initial scope is the `default` namespace. Use `memory_propose` for writes. Notes await review or enter quarantine. For trusted administration only, append `--owner` to `args` for this server. See [roles](docs/ROLES.md).

For access to both `default` and `work`, append `"--stdio-namespace", "default", "--stdio-namespace", "work"` to Cline’s `args`.

The server creates missing directories automatically. No environment variables, token, or profile are required.

## 4. Check the first connection

Cline sends `initialize`, waits for the response, then sends `notifications/initialized`. The next `tools/list` should return **14 tools**.

Ask Cline to call `memory_verify` with `{}` and confirm the result contains `"ok": true`. Alternatively, call `memory_search` with `{"query":"test"}`. A fresh vault returns `{"hits":[]}`.

When reading rules, call `active_rules_digest` and follow `next_cursor` until it is absent. Results are paged to stay under the MCP size cap. An empty or absent tool result is not proof that no rules exist. Use `fields: "summary"` to list ids cheaply, then fetch bodies with `memory_get`. See [paging for agents](docs/MCP-PAGING.md).
