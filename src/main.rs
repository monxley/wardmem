use std::io::{self, IsTerminal, Read};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use wardmem::acl::Principal;
use wardmem::import::{import_obsidian, ImportOptions};
use wardmem::mcp::{
    generate_token, parse_bind, parse_capability, parse_guard_mode, serve_http, serve_stdio,
    HttpAllowlist,
};
use wardmem::store::{MemoryStore, StoreConfig};
use wardmem::TrustLevel;

#[derive(Parser)]
#[command(
    name = "wardmem",
    about = "Security-first local-first shared memory for AI agents"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Serve {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long, default_value = "stdio")]
        transport: String,
        #[arg(long, default_value = "127.0.0.1:8765")]
        bind: String,
        #[arg(long, default_value = "reject")]
        guard_mode: String,
        #[arg(long)]
        export_root: Option<PathBuf>,
        #[arg(long)]
        token_env: Option<String>,
        #[arg(long = "allowed-host")]
        allowed_hosts: Vec<String>,
        #[arg(long = "allowed-origin")]
        allowed_origins: Vec<String>,
    },
    ImportObsidian {
        #[arg(long)]
        src: PathBuf,
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        namespace: String,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        redact: bool,
        #[arg(long, default_value = "agent_draft")]
        trust: String,
    },
    Reindex {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        data_dir: PathBuf,
    },
    Verify {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        data_dir: PathBuf,
    },
    Token {
        #[command(subcommand)]
        command: TokenCommand,
    },
    Promote {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        id: String,
        #[arg(long)]
        to: String,
        #[arg(long)]
        reason: String,
    },
    Revoke {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        id: String,
        #[arg(long)]
        reason: String,
    },
}

#[derive(Subcommand)]
enum TokenCommand {
    Add {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        client_id: String,
        #[arg(long = "namespace", required = true)]
        namespaces: Vec<String>,
        #[arg(long = "capability", required = true)]
        capabilities: Vec<String>,
        #[arg(long)]
        expires_at: Option<String>,
        #[arg(long)]
        token_env: Option<String>,
    },
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("{err}");
            ExitCode::from(1)
        }
    }
}

fn run() -> wardmem::Result<ExitCode> {
    let cli = Cli::parse();
    match cli.command {
        Command::Serve {
            vault,
            data_dir,
            transport,
            bind,
            guard_mode,
            export_root,
            token_env,
            allowed_hosts,
            allowed_origins,
        } => {
            let mut store = open_store(vault, data_dir)?;
            store.set_guard_mode(parse_guard_mode(&guard_mode)?);
            match transport.as_str() {
                "stdio" => {
                    let principal = stdio_principal(&store, token_env.as_deref())?;
                    tokio_block(serve_stdio(store, principal, export_root))?;
                    Ok(ExitCode::SUCCESS)
                }
                "http" => {
                    let addr: SocketAddr = parse_bind(&bind)?;
                    let allowlist = HttpAllowlist::parse(&allowed_hosts, &allowed_origins)?;
                    tokio_block(serve_http(store, addr, export_root, allowlist))?;
                    Ok(ExitCode::SUCCESS)
                }
                other => Err(wardmem::Error::Message(format!(
                    "unknown transport {other}"
                ))),
            }
        }
        Command::ImportObsidian {
            src,
            vault,
            data_dir,
            namespace,
            dry_run,
            redact,
            trust,
        } => {
            let trust = TrustLevel::parse(&trust)?;
            let options = ImportOptions {
                src,
                namespace,
                dry_run,
                trust,
                redact,
            };
            let report = if dry_run {
                import_obsidian(None, &options)?
            } else {
                let mut store = open_store(vault, data_dir)?;
                if redact {
                    store.set_guard_mode(wardmem::GuardMode::Redact);
                }
                import_obsidian(Some(&mut store), &options)?
            };
            println!(
                "imported {} skipped {} dry_run={}",
                report.imported,
                report.skipped.len(),
                report.dry_run
            );
            for skip in &report.skipped {
                println!("skipped {} {}", skip.path, skip.rule_ids.join(","));
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Reindex { vault, data_dir } => {
            let mut store = open_store(vault, data_dir)?;
            let count = store.reindex()?;
            println!("reindexed {count} notes");
            Ok(ExitCode::SUCCESS)
        }
        Command::Verify { vault, data_dir } => {
            let store = open_store(vault, data_dir)?;
            let report = store.verify()?;
            if report.ok {
                println!(
                    "ok entries={} head_hash={}",
                    report.entries, report.head_hash
                );
                Ok(ExitCode::SUCCESS)
            } else if let Some(failure) = report.failure {
                eprintln!("verify failed at seq {}: {}", failure.seq, failure.reason);
                Ok(ExitCode::from(2))
            } else {
                eprintln!("verify failed");
                Ok(ExitCode::from(2))
            }
        }
        Command::Token {
            command:
                TokenCommand::Add {
                    data_dir,
                    client_id,
                    namespaces,
                    capabilities,
                    expires_at,
                    token_env,
                },
        } => {
            std::fs::create_dir_all(&data_dir)?;
            let mut tokens = wardmem::TokenStore::open(data_dir.join("tokens.json"))?;
            let (token, generated) = read_or_generate_token(token_env.as_deref())?;
            let caps = capabilities
                .iter()
                .map(|cap| parse_capability(cap))
                .collect::<wardmem::Result<Vec<_>>>()?;
            tokens.add_token(&token, &client_id, namespaces, caps, expires_at)?;
            if generated {
                println!("{token}");
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Promote {
            vault,
            data_dir,
            id,
            to,
            reason,
        } => {
            let mut store = open_store(vault, data_dir)?;
            let to = TrustLevel::parse(&to)?;
            let result = store.promote(&Principal::local_owner(), &id, to, &reason)?;
            println!("{} {}", result.id, result.trust_level.as_str());
            Ok(ExitCode::SUCCESS)
        }
        Command::Revoke {
            vault,
            data_dir,
            id,
            reason,
        } => {
            let mut store = open_store(vault, data_dir)?;
            store.revoke(&Principal::local_owner(), &id, &reason)?;
            println!("revoked {id}");
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn open_store(vault: PathBuf, data_dir: PathBuf) -> wardmem::Result<MemoryStore> {
    MemoryStore::open(StoreConfig {
        vault_root: vault,
        data_dir,
    })
}

fn stdio_principal(store: &MemoryStore, token_env: Option<&str>) -> wardmem::Result<Principal> {
    let Some(var) = token_env else {
        return Ok(Principal::local_owner());
    };
    let token = std::env::var(var).map_err(|_| wardmem::Error::Unauthorized)?;
    store.authenticate(&token)
}

fn read_or_generate_token(token_env: Option<&str>) -> wardmem::Result<(String, bool)> {
    if let Some(var) = token_env {
        let token = std::env::var(var).map_err(|_| {
            wardmem::Error::Message(format!("environment variable {var} is not set"))
        })?;
        if token.trim().is_empty() {
            return Err(wardmem::Error::Message("token is empty".to_string()));
        }
        return Ok((token, false));
    }
    if !io::stdin().is_terminal() {
        let mut buf = String::new();
        io::stdin().read_to_string(&mut buf)?;
        let token = buf.trim().to_string();
        if !token.is_empty() {
            return Ok((token, false));
        }
    }
    Ok((generate_token()?, true))
}

fn tokio_block<F>(future: F) -> wardmem::Result<()>
where
    F: std::future::Future<Output = wardmem::Result<()>>,
{
    let runtime = tokio::runtime::Runtime::new()?;
    runtime.block_on(future)
}
