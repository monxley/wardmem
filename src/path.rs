use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::error::{Error, Result};

pub fn validate_namespace(namespace: &str) -> Result<()> {
    if namespace.is_empty()
        || !namespace
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err(Error::InvalidNamespace(namespace.to_string()));
    }
    Ok(())
}

/// Resolve `relative` under `vault_root`, rejecting `..`, absolute paths, and
/// symlinks whose canonical target lies outside the vault.
pub fn resolve_in_vault(vault_root: &Path, relative: &Path) -> Result<PathBuf> {
    if relative.is_absolute() {
        return Err(Error::PathEscape(relative.to_path_buf()));
    }

    for component in relative.components() {
        match component {
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(Error::PathEscape(relative.to_path_buf()));
            }
            Component::CurDir | Component::Normal(_) => {}
        }
    }

    fs::create_dir_all(vault_root)?;
    let root = fs::canonicalize(vault_root)?;
    let mut current = root.clone();

    for component in relative.components() {
        let Component::Normal(name) = component else {
            continue;
        };
        current.push(name);
        if let Ok(meta) = fs::symlink_metadata(&current) {
            if meta.file_type().is_symlink() {
                let resolved = fs::canonicalize(&current)?;
                if !resolved.starts_with(&root) {
                    return Err(Error::PathEscape(relative.to_path_buf()));
                }
                current = resolved;
            } else {
                let resolved = fs::canonicalize(&current)?;
                if !resolved.starts_with(&root) {
                    return Err(Error::PathEscape(relative.to_path_buf()));
                }
            }
        }
    }

    if current.exists() {
        let resolved = fs::canonicalize(&current)?;
        if !resolved.starts_with(&root) {
            return Err(Error::PathEscape(relative.to_path_buf()));
        }
        return Ok(resolved);
    }

    if !current.starts_with(&root) {
        return Err(Error::PathEscape(relative.to_path_buf()));
    }
    Ok(current)
}

/// Confine a synced relative path to `{namespace}/...` inside the vault.
pub fn resolve_in_namespace(
    vault_root: &Path,
    namespace: &str,
    relative: &Path,
) -> Result<PathBuf> {
    validate_namespace(namespace)?;
    if relative.as_os_str().is_empty() {
        return Err(Error::Message("synced note path is empty".to_string()));
    }
    if relative.is_absolute() {
        return Err(Error::PathEscape(relative.to_path_buf()));
    }
    let mut first_normal = None;
    for component in relative.components() {
        match component {
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(Error::PathEscape(relative.to_path_buf()));
            }
            Component::CurDir => {}
            Component::Normal(name) => {
                if first_normal.is_none() {
                    first_normal = Some(name.to_os_string());
                }
            }
        }
    }
    let Some(first) = first_normal else {
        return Err(Error::PathEscape(relative.to_path_buf()));
    };
    if first != namespace {
        return Err(Error::Message(
            "synced path is outside the active namespace".to_string(),
        ));
    }
    let dest = resolve_in_vault(vault_root, relative)?;
    fs::create_dir_all(vault_root.join(namespace))?;
    let ns_root = fs::canonicalize(vault_root.join(namespace))?;
    if dest.exists() {
        let resolved = fs::canonicalize(&dest)?;
        if !resolved.starts_with(&ns_root) {
            return Err(Error::PathEscape(relative.to_path_buf()));
        }
        return Ok(resolved);
    }
    if !dest.starts_with(&ns_root) && !dest.starts_with(vault_root.join(namespace)) {
        return Err(Error::PathEscape(relative.to_path_buf()));
    }
    Ok(dest)
}

pub fn note_relative_path(namespace: &str, filename: &str) -> Result<PathBuf> {
    validate_namespace(namespace)?;
    if filename.contains('/') || filename.contains('\\') || filename.contains("..") {
        return Err(Error::PathEscape(PathBuf::from(filename)));
    }
    Ok(PathBuf::from(namespace).join(filename))
}

pub fn slugify(title: &str) -> String {
    let mut slug = String::new();
    let mut prev_dash = false;
    for ch in title.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if ch.is_alphanumeric() {
            slug.push(ch);
            prev_dash = false;
        } else if !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
    }
    let slug = slug.trim_matches('-').to_string();
    if slug.is_empty() {
        "note".to_string()
    } else {
        slug
    }
}

pub fn revision_filename(date: &str, slug: &str, revision: u32) -> String {
    if revision <= 1 {
        format!("{date}-{slug}.md")
    } else {
        format!("{date}-{slug}-r{revision}.md")
    }
}
