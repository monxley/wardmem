use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use wardmem::index::SearchQuery;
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
    Search {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        query: String,
        #[arg(long)]
        namespace: Option<String>,
        #[arg(long)]
        include_quarantined: bool,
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
        Command::Reindex { vault, data_dir } => {
            let mut store = MemoryStore::open(StoreConfig {
                vault_root: vault,
                data_dir,
            })?;
            let count = store.reindex()?;
            println!("reindexed {count} notes");
            Ok(ExitCode::SUCCESS)
        }
        Command::Verify { vault, data_dir } => {
            let store = MemoryStore::open(StoreConfig {
                vault_root: vault,
                data_dir,
            })?;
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
        Command::Search {
            vault,
            data_dir,
            query,
            namespace,
            include_quarantined,
        } => {
            let store = MemoryStore::open(StoreConfig {
                vault_root: vault,
                data_dir,
            })?;
            let hits = store.search(&SearchQuery {
                query,
                namespace,
                min_trust: TrustLevel::AgentDraft,
                include_quarantined,
                as_of: None,
                limit: 10,
            })?;
            for hit in hits {
                println!(
                    "{}\t{}\t{}\t{}",
                    hit.id,
                    hit.namespace,
                    hit.trust_level.as_str(),
                    hit.title
                );
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}
