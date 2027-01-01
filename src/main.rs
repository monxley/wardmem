use std::io::{self, IsTerminal, Read};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use wardmem::acl::{Capability, Principal, Role};
use wardmem::import::{import_obsidian, ImportOptions};
use wardmem::mcp::{generate_token, parse_bind, parse_capability, parse_guard_mode, HttpAllowlist};
use wardmem::store::{MemoryStore, StoreConfig};
use wardmem::TrustLevel;

#[derive(Parser)]
#[command(
    name = "wardmem",
    version,
    about = "Security-first local-first shared memory for AI agents"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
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
        #[arg(
            long,
            visible_alias = "trust-local-owner",
            conflicts_with = "token_env"
        )]
        owner: bool,
        #[arg(long, conflicts_with = "token_env")]
        stdio_role: Option<Role>,
        #[arg(
            long = "stdio-namespace",
            env = "WARDMEM_STDIO_NAMESPACES",
            value_delimiter = ',',
            conflicts_with = "token_env"
        )]
        stdio_namespaces: Vec<String>,
        #[arg(long = "allowed-host")]
        allowed_hosts: Vec<String>,
        #[arg(long = "allowed-origin")]
        allowed_origins: Vec<String>,
        #[arg(long, default_value = "127.0.0.1:8766")]
        noise_bind: String,
        #[arg(long, default_value_t = 600)]
        amcp_epoch_secs: u64,
        #[arg(long, default_value_t = 15)]
        amcp_grace_secs: u64,
        #[arg(long, default_value_t = 30)]
        amcp_quota: usize,
        #[arg(long, default_value_t = 50)]
        amcp_slot_ms: u64,
        #[arg(long, default_value_t = 10)]
        amcp_jitter_ms: u64,
        #[arg(long, default_value_t = 35)]
        amcp_search_deadline_ms: u64,
        #[arg(long = "ohttp-relay")]
        ohttp_relays: Vec<String>,
        #[arg(long)]
        tor_socks: Option<String>,
        #[arg(long, default_value_t = 1.0)]
        poisson_mean: f64,
        #[arg(long)]
        poisson_zero_ms: bool,
        #[arg(long)]
        pqnoise: bool,
        #[arg(long)]
        mcp_max_result_bytes: Option<usize>,
    },
    Bridge {
        #[arg(long)]
        profile: String,
        #[arg(long)]
        store: PathBuf,
    },
    Invite {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        namespace: String,
        #[arg(long)]
        cap: String,
        #[arg(long, default_value = "10m")]
        ttl: String,
        #[arg(long, default_value = "http://127.0.0.1:8765/amcp")]
        http_endpoint: String,
        #[arg(long, default_value = "127.0.0.1:8766")]
        noise_endpoint: String,
    },
    Connect {
        uri: String,
        #[arg(long = "for")]
        profile: String,
        #[arg(long)]
        store: PathBuf,
    },
    Delegate {
        #[arg(long)]
        store: PathBuf,
        #[arg(long)]
        profile: String,
        #[arg(long)]
        count: usize,
        #[arg(long, default_value = "read")]
        cap: String,
    },
    QuarantineReset {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        namespace: String,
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
        #[arg(long)]
        json: bool,
    },
    Verify {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        json: bool,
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
    Consolidate {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        namespace: Option<String>,
        #[arg(long)]
        check_drift: bool,
    },
    Retract {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        id: String,
        #[arg(long)]
        reason: String,
    },
    Sync {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        namespace: String,
        #[arg(long)]
        listen: Option<String>,
        #[arg(long)]
        peer: Option<String>,
        #[arg(long)]
        keygen: bool,
        #[arg(long)]
        pqnoise: bool,
    },
    Migrate {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        backup_dir: Option<PathBuf>,
    },
    Fleet {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        health: bool,
    },
    Backup {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        verify: bool,
    },
    AuditLeakage {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long, default_value_t = 0.02)]
        threshold: f64,
        #[arg(long)]
        json: bool,
    },
    Doctor {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        json: bool,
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
        #[arg(long)]
        role: Option<Role>,
        #[arg(long = "capability", required_unless_present = "role")]
        capabilities: Vec<String>,
        #[arg(long)]
        expires_at: Option<String>,
        #[arg(long)]
        token_env: Option<String>,
    },
    Revoke {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        client_id: String,
    },
    Rotate {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        client_id: String,
        #[arg(long = "namespace", required = true)]
        namespaces: Vec<String>,
        #[arg(long)]
        role: Option<Role>,
        #[arg(long = "capability", required_unless_present = "role")]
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
    let Some(command) = cli.command else {
        return Err(wardmem::Error::Message(
            "missing command; try wardmem --help or wardmem --version".to_string(),
        ));
    };
    match command {
        Command::Serve {
            vault,
            data_dir,
            transport,
            bind,
            guard_mode,
            export_root,
            token_env,
            owner,
            stdio_role,
            stdio_namespaces,
            allowed_hosts,
            allowed_origins,
            noise_bind,
            amcp_epoch_secs,
            amcp_grace_secs,
            amcp_quota,
            amcp_slot_ms,
            amcp_jitter_ms,
            amcp_search_deadline_ms,
            ohttp_relays,
            tor_socks,
            poisson_mean,
            poisson_zero_ms,
            pqnoise,
            mcp_max_result_bytes,
        } => {
            let privacy = wardmem::privacy::ServePrivacy::parse(
                &ohttp_relays,
                tor_socks.as_deref(),
                poisson_mean,
                poisson_zero_ms,
                pqnoise,
            )?;
            let mut store = open_store(vault, data_dir.clone())?;
            store.set_guard_mode(parse_guard_mode(&guard_mode)?);
            match transport.as_str() {
                "stdio" => {
                    let principal = stdio_principal(
                        &store,
                        token_env.as_deref(),
                        owner,
                        stdio_role,
                        stdio_namespaces,
                    )?;
                    tokio_block(wardmem::mcp::serve_stdio_with_privacy_and_cap(
                        store,
                        principal,
                        export_root,
                        privacy,
                        mcp_max_result_bytes,
                    ))?;
                    Ok(ExitCode::SUCCESS)
                }
                "http" => {
                    let addr: SocketAddr = parse_bind(&bind)?;
                    let allowlist = HttpAllowlist::parse(&allowed_hosts, &allowed_origins)?;
                    tokio_block(wardmem::mcp::serve_http_with_privacy_and_cap(
                        store,
                        addr,
                        export_root,
                        allowlist,
                        privacy,
                        mcp_max_result_bytes,
                    ))?;
                    Ok(ExitCode::SUCCESS)
                }
                "amcp" => {
                    wardmem::features::require(
                        wardmem::features::ADVANCED,
                        "advanced",
                        "AMCP transport",
                    )?;
                    #[cfg(feature = "advanced")]
                    {
                        let http_addr: SocketAddr = parse_bind(&bind)?;
                        let noise_addr: SocketAddr = parse_bind(&noise_bind)?;
                        let config = wardmem::amcp::AmcpConfig {
                            epoch_secs: amcp_epoch_secs,
                            grace_secs: amcp_grace_secs,
                            quota: amcp_quota,
                            slot_ms: amcp_slot_ms,
                            jitter_ms: amcp_jitter_ms,
                            search_deadline_ms: amcp_search_deadline_ms,
                            http_endpoint: format!("http://{http_addr}/amcp"),
                            noise_endpoint: noise_addr.to_string(),
                        };
                        let engine = wardmem::amcp::AmcpEngine::new(store, data_dir, config)?;
                        engine.set_privacy(privacy);
                        tokio_block(wardmem::amcp::serve_amcp(
                            std::sync::Arc::new(engine),
                            http_addr,
                            noise_addr,
                        ))?;
                        Ok(ExitCode::SUCCESS)
                    }
                    #[cfg(not(feature = "advanced"))]
                    {
                        let _ = (
                            store,
                            data_dir,
                            bind,
                            noise_bind,
                            amcp_epoch_secs,
                            amcp_grace_secs,
                            amcp_quota,
                            amcp_slot_ms,
                            amcp_jitter_ms,
                            amcp_search_deadline_ms,
                            privacy,
                        );
                        unreachable!("AMCP transport requires the advanced feature")
                    }
                }
                other => Err(wardmem::Error::Message(format!(
                    "unknown transport {other}"
                ))),
            }
        }
        Command::Bridge { profile, store } => {
            wardmem::features::require(wardmem::features::ADVANCED, "advanced", "wardmem bridge")?;
            #[cfg(feature = "advanced")]
            {
                tokio_block(wardmem::amcp::serve_bridge(&profile, store))?;
                Ok(ExitCode::SUCCESS)
            }
            #[cfg(not(feature = "advanced"))]
            {
                let _ = (profile, store);
                unreachable!("wardmem bridge requires the advanced feature")
            }
        }
        Command::Invite {
            data_dir,
            namespace,
            cap,
            ttl,
            http_endpoint,
            noise_endpoint,
        } => {
            wardmem::features::require(wardmem::features::ADVANCED, "advanced", "wardmem invite")?;
            #[cfg(feature = "advanced")]
            {
                let uri = wardmem::amcp::cli::invite(
                    &data_dir,
                    &namespace,
                    &cap,
                    &ttl,
                    &http_endpoint,
                    &noise_endpoint,
                )?;
                println!("{uri}");
                Ok(ExitCode::SUCCESS)
            }
            #[cfg(not(feature = "advanced"))]
            {
                let _ = (data_dir, namespace, cap, ttl, http_endpoint, noise_endpoint);
                unreachable!("wardmem invite requires the advanced feature")
            }
        }
        Command::Connect {
            uri,
            profile,
            store,
        } => {
            wardmem::features::require(wardmem::features::ADVANCED, "advanced", "wardmem connect")?;
            #[cfg(feature = "advanced")]
            {
                tokio_block(wardmem::amcp::cli::connect(&uri, &profile, &store))?;
                Ok(ExitCode::SUCCESS)
            }
            #[cfg(not(feature = "advanced"))]
            {
                let _ = (uri, profile, store);
                unreachable!("wardmem connect requires the advanced feature")
            }
        }
        Command::Delegate {
            store,
            profile,
            count,
            cap,
        } => {
            wardmem::features::require(
                wardmem::features::ADVANCED,
                "advanced",
                "wardmem delegate",
            )?;
            #[cfg(feature = "advanced")]
            {
                let exported =
                    tokio_block_value(wardmem::amcp::cli::delegate(&store, &profile, count, &cap))?;
                println!("{exported}");
                Ok(ExitCode::SUCCESS)
            }
            #[cfg(not(feature = "advanced"))]
            {
                let _ = (store, profile, count, cap);
                unreachable!("wardmem delegate requires the advanced feature")
            }
        }
        Command::QuarantineReset {
            data_dir,
            namespace,
        } => {
            wardmem::features::require(
                wardmem::features::ADVANCED,
                "advanced",
                "wardmem quarantine-reset",
            )?;
            #[cfg(feature = "advanced")]
            {
                wardmem::amcp::cli::quarantine_reset(&data_dir, &namespace)?;
                println!("reset {namespace}");
                Ok(ExitCode::SUCCESS)
            }
            #[cfg(not(feature = "advanced"))]
            {
                let _ = (data_dir, namespace);
                unreachable!("wardmem quarantine-reset requires the advanced feature")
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
        Command::Reindex {
            vault,
            data_dir,
            json,
        } => {
            let mut store = open_store(vault, data_dir)?;
            let count = store.reindex()?;
            if json {
                wardmem::ops::print_json(&wardmem::ops::envelope(
                    "reindex",
                    "ok",
                    serde_json::json!(wardmem::ops::MetricsBlock::default()),
                    serde_json::json!({ "notes": count }),
                ));
            } else {
                println!("reindexed {count} notes");
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Verify {
            vault,
            data_dir,
            json,
        } => {
            let store = open_store(vault, data_dir)?;
            let report = store.verify()?;
            if json {
                wardmem::ops::print_json(&wardmem::ops::envelope(
                    "verify",
                    if report.ok { "ok" } else { "fail" },
                    serde_json::json!(wardmem::ops::MetricsBlock::default()),
                    serde_json::json!({
                        "ok": report.ok,
                        "entries": report.entries,
                        "head_hash": report.head_hash,
                        "failure": report.failure.as_ref().map(|f| f.reason.clone()),
                    }),
                ));
            } else if report.ok {
                println!(
                    "ok entries={} head_hash={}",
                    report.entries, report.head_hash
                );
            } else if let Some(failure) = &report.failure {
                eprintln!("verify failed at seq {}: {}", failure.seq, failure.reason);
            } else {
                eprintln!("verify failed");
            }
            if report.ok {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(2))
            }
        }
        Command::Token { command } => match command {
            TokenCommand::Add {
                data_dir,
                client_id,
                namespaces,
                capabilities,
                role,
                expires_at,
                token_env,
            } => {
                std::fs::create_dir_all(&data_dir)?;
                let mut tokens = wardmem::TokenStore::open(data_dir.join("tokens.json"))?;
                let (token, generated) = read_or_generate_token(token_env.as_deref())?;
                let caps = token_capabilities(role, &capabilities)?;
                tokens
                    .add_token_with_role(&token, &client_id, namespaces, caps, role, expires_at)?;
                if generated {
                    println!("{token}");
                }
                Ok(ExitCode::SUCCESS)
            }
            TokenCommand::Revoke {
                data_dir,
                client_id,
            } => {
                let mut tokens = wardmem::TokenStore::open(data_dir.join("tokens.json"))?;
                let removed = tokens.revoke_client(&client_id)?;
                println!("revoked {removed} token(s) for {client_id}");
                Ok(ExitCode::SUCCESS)
            }
            TokenCommand::Rotate {
                data_dir,
                client_id,
                namespaces,
                capabilities,
                role,
                expires_at,
                token_env,
            } => {
                let mut tokens = wardmem::TokenStore::open(data_dir.join("tokens.json"))?;
                let (token, generated) = read_or_generate_token(token_env.as_deref())?;
                let caps = token_capabilities(role, &capabilities)?;
                tokens.rotate_client_with_role(
                    &client_id, &token, namespaces, caps, role, expires_at,
                )?;
                if generated {
                    println!("{token}");
                }
                Ok(ExitCode::SUCCESS)
            }
        },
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
        Command::Consolidate {
            vault,
            data_dir,
            namespace,
            check_drift,
        } => {
            let mut store = open_store(vault, data_dir)?;
            let (report, drift) = store.consolidate(namespace.as_deref(), check_drift)?;
            println!(
                "consolidated groups={} summarized={} audit_retained={}",
                report.groups, report.summarized, report.retained_audit
            );
            if let Some(drift) = drift {
                println!(
                    "kl_drift namespace={} kl={:.4} flagged={}",
                    drift.namespace, drift.kl_divergence, drift.flagged
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Retract {
            vault,
            data_dir,
            id,
            reason,
        } => {
            let mut store = open_store(vault, data_dir)?;
            let report = store.retract(&Principal::local_owner(), &id, &reason)?;
            println!("retracted {}", report.retracted.join(","));
            Ok(ExitCode::SUCCESS)
        }
        Command::Sync {
            vault,
            data_dir,
            namespace,
            listen,
            peer,
            keygen,
            pqnoise,
        } => {
            wardmem::features::require(wardmem::features::SYNC, "sync", "wardmem sync")?;
            if pqnoise {
                wardmem::features::require(
                    wardmem::features::ADVANCED,
                    "advanced",
                    "wardmem sync --pqnoise",
                )?;
            }
            #[cfg(feature = "sync")]
            {
                if keygen {
                    let key = wardmem::sync::load_or_create_key(&data_dir, &namespace)?;
                    println!(
                        "sync key ready path={} fingerprint={}",
                        wardmem::sync::key_path(&data_dir, &namespace).display(),
                        blake3::hash(&key).to_hex()
                    );
                    return Ok(ExitCode::SUCCESS);
                }
                if let Some(bind) = listen {
                    let store = open_store(vault, data_dir.clone())?;
                    let addr: SocketAddr = wardmem::mcp::parse_bind(&bind)?;
                    tokio_block(wardmem::sync::listen(
                        store, data_dir, namespace, addr, pqnoise,
                    ))?;
                    return Ok(ExitCode::SUCCESS);
                }
                if let Some(peer) = peer {
                    let mut store = open_store(vault, data_dir.clone())?;
                    let addr: SocketAddr = peer.parse().map_err(|_| {
                        wardmem::Error::Message("invalid --peer address".to_string())
                    })?;
                    let report = tokio_block_value(wardmem::sync::pull(
                        &mut store, &data_dir, &namespace, addr, pqnoise,
                    ))?;
                    println!(
                        "synced namespace={} pulled={} pushed={} lag={} local_head={}",
                        report.namespace,
                        report.pulled,
                        report.pushed,
                        report.lag,
                        report.local_head
                    );
                    return Ok(ExitCode::SUCCESS);
                }
                Err(wardmem::Error::Message(
                    "sync requires --keygen, --listen, or --peer".to_string(),
                ))
            }
            #[cfg(not(feature = "sync"))]
            {
                let _ = (vault, data_dir, namespace, listen, peer, keygen, pqnoise);
                unreachable!("wardmem sync requires the sync feature")
            }
        }
        Command::Migrate {
            vault,
            data_dir,
            dry_run,
            backup_dir,
        } => {
            let report =
                wardmem::ops::migrate_store(&vault, &data_dir, dry_run, backup_dir.as_deref())?;
            println!(
                "migrate from={} to={} dry_run={} backup_ok={} notes={}",
                report.from, report.to, report.dry_run, report.backup_ok, report.notes
            );
            for action in report.actions {
                println!("action {action}");
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Fleet {
            vault,
            data_dir,
            config,
            health,
        } => {
            wardmem::features::require(wardmem::features::SYNC, "sync", "wardmem fleet")?;
            #[cfg(feature = "sync")]
            {
                let fleet = wardmem::ops::fleet::load_fleet_config(config.as_deref())?;
                let report = if health {
                    tokio_block_value(wardmem::ops::fleet_health(&vault, &data_dir, &fleet))?
                } else {
                    wardmem::ops::fleet_status(&vault, &data_dir, &fleet)?
                };
                println!("{}", serde_json::to_string_pretty(&report)?);
                if health && !report.healthy {
                    Ok(ExitCode::from(2))
                } else {
                    Ok(ExitCode::SUCCESS)
                }
            }
            #[cfg(not(feature = "sync"))]
            {
                let _ = (vault, data_dir, config, health);
                unreachable!("wardmem fleet requires the sync feature")
            }
        }
        Command::Backup {
            vault,
            data_dir,
            out,
            verify,
        } => {
            let report = wardmem::ops::create_backup(&vault, &data_dir, &out)?;
            if verify {
                let checked = wardmem::ops::verify_backup(&out)?;
                println!(
                    "backup files={} hash={} verified={}",
                    checked.files, checked.archive_hash, checked.verified
                );
            } else {
                println!(
                    "backup files={} hash={} verified={}",
                    report.files, report.archive_hash, report.verified
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::AuditLeakage {
            vault,
            data_dir,
            threshold,
            json,
        } => {
            let store = open_store(vault, data_dir)?;
            let report = wardmem::ops::audit_leakage(&store, threshold)?;
            if json {
                wardmem::ops::print_json(&wardmem::ops::envelope(
                    "audit-leakage",
                    if report.passed { "ok" } else { "fail" },
                    serde_json::json!(wardmem::ops::MetricsBlock::default()),
                    serde_json::to_value(&report)?,
                ));
            } else {
                println!("{}", serde_json::to_string_pretty(&report)?);
            }
            if report.passed {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(2))
            }
        }
        Command::Doctor {
            vault,
            data_dir,
            json,
        } => {
            let report = wardmem::ops::doctor(&vault, &data_dir)?;
            if json {
                wardmem::ops::print_json(&wardmem::ops::envelope(
                    "doctor",
                    if report.ok { "ok" } else { "fail" },
                    serde_json::json!(wardmem::ops::MetricsBlock::default()),
                    serde_json::to_value(&report)?,
                ));
            } else {
                println!("{}", serde_json::to_string_pretty(&report)?);
            }
            if report.ok {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(2))
            }
        }
    }
}

fn open_store(vault: PathBuf, data_dir: PathBuf) -> wardmem::Result<MemoryStore> {
    MemoryStore::open(StoreConfig {
        vault_root: vault,
        data_dir,
    })
}

fn token_capabilities(role: Option<Role>, caps: &[String]) -> wardmem::Result<Vec<Capability>> {
    if caps.is_empty() {
        return role
            .map(Role::default_capabilities)
            .ok_or(wardmem::Error::Unauthorized);
    }
    caps.iter().map(|cap| parse_capability(cap)).collect()
}

fn stdio_principal(
    store: &MemoryStore,
    token_env: Option<&str>,
    owner: bool,
    role: Option<Role>,
    namespaces: Vec<String>,
) -> wardmem::Result<Principal> {
    if let Some(var) = token_env {
        if std::env::var_os("WARDMEM_STDIO_ROLE").is_some() {
            return Err(wardmem::Error::Message(
                "--token-env conflicts with WARDMEM_STDIO_ROLE".into(),
            ));
        }
        let token = std::env::var(var).map_err(|_| wardmem::Error::Unauthorized)?;
        return store.authenticate(&token);
    }
    if owner && role.is_some_and(|r| r != Role::Owner) {
        return Err(wardmem::Error::Message(
            "--owner conflicts with non-owner --stdio-role".into(),
        ));
    }
    let role = match (owner, role) {
        (true, _) => Role::Owner,
        (_, Some(role)) => role,
        (false, None) => match std::env::var("WARDMEM_STDIO_ROLE").as_deref() {
            Err(std::env::VarError::NotPresent) | Ok("agent") => Role::Agent,
            Ok("auditor") => Role::Auditor,
            Ok("external_agent") => Role::ExternalAgent,
            _ => return Err(wardmem::Error::Message(
                "WARDMEM_STDIO_ROLE accepts only agent, external_agent or auditor. Owner and Orchestrator require CLI flags (--owner, --trust-local-owner, --stdio-role owner or --stdio-role orchestrator)".into(),
            )),
        },
    };
    let principal = Principal::for_local_stdio(role, namespaces)?;
    if role == Role::Owner {
        eprintln!("WARNING: unauthenticated stdio is running with Owner privileges");
    }
    Ok(principal)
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

#[cfg(any(feature = "sync", feature = "advanced"))]
fn tokio_block_value<F, T>(future: F) -> wardmem::Result<T>
where
    F: std::future::Future<Output = wardmem::Result<T>>,
{
    let runtime = tokio::runtime::Runtime::new()?;
    runtime.block_on(future)
}
