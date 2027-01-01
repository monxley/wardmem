//! Health, integrity, and permission checks for a local vault.

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::store::{MemoryStore, StoreConfig};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DoctorCheck {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DoctorReport {
    pub ok: bool,
    pub version: String,
    pub checks: Vec<DoctorCheck>,
}

pub fn doctor(vault: &Path, data_dir: &Path) -> Result<DoctorReport> {
    let mut checks = vec![
        check_exists("vault", vault),
        check_exists("data_dir", data_dir),
        check_mode("audit.jsonl", &data_dir.join("audit.jsonl")),
        check_mode("index.sqlite", &data_dir.join("index.sqlite")),
        check_mode("tokens.json", &data_dir.join("tokens.json")),
    ];

    // Doctor is a diagnostic. It must not create a missing vault or data
    // directory: the first run would otherwise fail the existence checks and
    // the second run would look healthy only because doctor wrote the folders.
    if !vault.exists() || !data_dir.exists() {
        checks.push(DoctorCheck {
            name: "open".to_string(),
            ok: false,
            detail: "vault or data directory is missing; create them or start wardmem serve before running doctor".to_string(),
        });
        return Ok(DoctorReport {
            ok: false,
            version: crate::version::VERSION.to_string(),
            checks,
        });
    }

    match MemoryStore::open_readonly(StoreConfig {
        vault_root: vault.to_path_buf(),
        data_dir: data_dir.to_path_buf(),
    }) {
        Ok(store) => {
            match store.staging_leftovers() {
                Ok(leftovers) if !leftovers.is_empty() => checks.push(DoctorCheck {
                    name: "staging".to_string(),
                    ok: false,
                    detail: format!(
                        "staging leftovers present and were left unchanged: {}",
                        leftovers.join(", ")
                    ),
                }),
                Ok(_) => checks.push(DoctorCheck {
                    name: "staging".to_string(),
                    ok: true,
                    detail: "none".to_string(),
                }),
                Err(err) => checks.push(DoctorCheck {
                    name: "staging".to_string(),
                    ok: false,
                    detail: err.to_string(),
                }),
            }
            match store.verify() {
                Ok(report) => checks.push(DoctorCheck {
                    name: "verify".to_string(),
                    ok: report.ok,
                    detail: if report.ok {
                        format!("entries={} head={}", report.entries, report.head_hash)
                    } else {
                        report
                            .failure
                            .map(|f| f.reason)
                            .unwrap_or_else(|| "verify failed".to_string())
                    },
                }),
                Err(err) => checks.push(DoctorCheck {
                    name: "verify".to_string(),
                    ok: false,
                    detail: err.to_string(),
                }),
            }
        }
        Err(err) => checks.push(DoctorCheck {
            name: "open".to_string(),
            ok: false,
            detail: err.to_string(),
        }),
    }

    let ok = checks.iter().all(|check| check.ok);
    Ok(DoctorReport {
        ok,
        version: crate::version::VERSION.to_string(),
        checks,
    })
}

fn check_exists(name: &str, path: &Path) -> DoctorCheck {
    DoctorCheck {
        name: name.to_string(),
        ok: path.exists(),
        detail: path.display().to_string(),
    }
}

fn check_mode(name: &str, path: &Path) -> DoctorCheck {
    if !path.exists() {
        return DoctorCheck {
            name: format!("perm:{name}"),
            ok: true,
            detail: "absent".to_string(),
        };
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        match fs::metadata(path) {
            Ok(meta) => {
                let mode = meta.permissions().mode() & 0o777;
                DoctorCheck {
                    name: format!("perm:{name}"),
                    ok: mode & 0o077 == 0,
                    detail: format!("{mode:o}"),
                }
            }
            Err(err) => DoctorCheck {
                name: format!("perm:{name}"),
                ok: false,
                detail: err.to_string(),
            },
        }
    }
    #[cfg(not(unix))]
    {
        let _ = fs::metadata(path);
        DoctorCheck {
            name: format!("perm:{name}"),
            ok: true,
            detail: "unchecked".to_string(),
        }
    }
}
