#[test]
fn cargo_lock_does_not_contain_unmaintained_chrono() {
    let lock = std::fs::read_to_string("Cargo.lock").expect("Cargo.lock");
    assert!(
        !lock.contains("name = \"chrono\""),
        "chrono must be removed so RUSTSEC-2026-0543 no longer matches"
    );
}
