use std::process::Command;

#[cfg(any(
    not(feature = "sync"),
    not(feature = "privacy"),
    not(feature = "advanced")
))]
use tempfile::TempDir;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_wardmem")
}

fn run(args: &[&str]) -> std::process::Output {
    Command::new(bin()).args(args).output().unwrap()
}

#[cfg(any(
    not(feature = "sync"),
    not(feature = "privacy"),
    not(feature = "advanced")
))]
fn stderr(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[cfg(not(feature = "sync"))]
#[test]
fn sync_without_feature_explains_rebuild() {
    let tmp = TempDir::new().unwrap();
    let output = run(&[
        "sync",
        "--vault",
        tmp.path().join("vault").to_str().unwrap(),
        "--data-dir",
        tmp.path().join("data").to_str().unwrap(),
        "--namespace",
        "notes",
        "--keygen",
    ]);
    assert!(!output.status.success(), "{output:?}");
    let err = stderr(&output);
    assert!(
        err.contains("`sync`") && err.contains("--features sync"),
        "unexpected error: {err}"
    );
}

#[cfg(not(feature = "sync"))]
#[test]
fn fleet_without_feature_explains_rebuild() {
    let tmp = TempDir::new().unwrap();
    let output = run(&[
        "fleet",
        "--vault",
        tmp.path().join("vault").to_str().unwrap(),
        "--data-dir",
        tmp.path().join("data").to_str().unwrap(),
    ]);
    assert!(!output.status.success(), "{output:?}");
    let err = stderr(&output);
    assert!(
        err.contains("`sync`") && err.contains("--features sync"),
        "unexpected error: {err}"
    );
}

#[cfg(not(feature = "advanced"))]
#[test]
fn amcp_transport_without_feature_explains_rebuild() {
    let tmp = TempDir::new().unwrap();
    let output = run(&[
        "serve",
        "--vault",
        tmp.path().join("vault").to_str().unwrap(),
        "--data-dir",
        tmp.path().join("data").to_str().unwrap(),
        "--transport",
        "amcp",
    ]);
    assert!(!output.status.success(), "{output:?}");
    let err = stderr(&output);
    assert!(
        err.contains("`advanced`") && err.contains("--features advanced"),
        "unexpected error: {err}"
    );
}

#[cfg(not(feature = "advanced"))]
#[test]
fn quarantine_reset_without_feature_explains_rebuild() {
    let tmp = TempDir::new().unwrap();
    let output = run(&[
        "quarantine-reset",
        "--data-dir",
        tmp.path().join("data").to_str().unwrap(),
        "--namespace",
        "notes",
    ]);
    assert!(!output.status.success(), "{output:?}");
    let err = stderr(&output);
    assert!(
        err.contains("`advanced`") && err.contains("--features advanced"),
        "unexpected error: {err}"
    );
}

#[cfg(not(feature = "advanced"))]
#[test]
fn invite_without_feature_explains_rebuild() {
    let tmp = TempDir::new().unwrap();
    let output = run(&[
        "invite",
        "--data-dir",
        tmp.path().join("data").to_str().unwrap(),
        "--namespace",
        "notes",
        "--cap",
        "read",
    ]);
    assert!(!output.status.success(), "{output:?}");
    let err = stderr(&output);
    assert!(
        err.contains("`advanced`") && err.contains("--features advanced"),
        "unexpected error: {err}"
    );
}

#[cfg(not(feature = "privacy"))]
#[test]
fn ohttp_flag_without_feature_explains_rebuild() {
    let tmp = TempDir::new().unwrap();
    let output = run(&[
        "serve",
        "--vault",
        tmp.path().join("vault").to_str().unwrap(),
        "--data-dir",
        tmp.path().join("data").to_str().unwrap(),
        "--transport",
        "stdio",
        "--ohttp-relay",
        "http://127.0.0.1:8780/ohttp",
    ]);
    assert!(!output.status.success(), "{output:?}");
    let err = stderr(&output);
    assert!(
        err.contains("`privacy`") && err.contains("--features privacy"),
        "unexpected error: {err}"
    );
}

#[cfg(not(feature = "advanced"))]
#[test]
fn pqnoise_flag_without_feature_explains_rebuild() {
    let tmp = TempDir::new().unwrap();
    let output = run(&[
        "serve",
        "--vault",
        tmp.path().join("vault").to_str().unwrap(),
        "--data-dir",
        tmp.path().join("data").to_str().unwrap(),
        "--transport",
        "stdio",
        "--pqnoise",
    ]);
    assert!(!output.status.success(), "{output:?}");
    let err = stderr(&output);
    assert!(
        err.contains("`advanced`") && err.contains("--features advanced"),
        "unexpected error: {err}"
    );
}

#[test]
fn default_stdio_help_still_lists_core_serve() {
    let output = run(&["--help"]);
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("serve"));
    assert!(stdout.contains("verify"));
}
