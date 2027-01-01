mod common;
#[path = "common/stdio.rs"]
mod stdio;

use common::{draft_write, TestEnv};
use serde_json::{json, Value};
use std::{fs, process::Command};
use stdio::StdioClient;
use tempfile::tempdir;
use wardmem::{
    acl::hash_token, ops::PolicyConfig, Capability, Error, OriginKind, Principal, Role, TokenStore,
    TrustLevel,
};

const BIN: &str = env!("CARGO_BIN_EXE_wardmem");

fn principal(role: Role) -> Principal {
    Principal {
        role,
        client_id: format!("{role:?}"),
        namespaces: vec![if role == Role::ExternalAgent {
            "notes"
        } else {
            "*"
        }
        .into()],
        capabilities: role.default_capabilities(),
    }
}

fn check<T>(result: wardmem::Result<T>, allowed: bool) {
    match result {
        Ok(_) => assert!(allowed, "unexpected access"),
        Err(Error::Unauthorized) => assert!(!allowed, "unexpected denial"),
        Err(e) => panic!("{e}"),
    }
}

#[test]
fn store_matrix() {
    for role in [
        Role::Owner,
        Role::Orchestrator,
        Role::Agent,
        Role::ExternalAgent,
        Role::Auditor,
    ] {
        let mut env = TestEnv::new();
        let store = &mut env.store;
        let p = principal(role);
        let reviewer = matches!(role, Role::Owner | Role::Orchestrator);
        let seed = store.write(draft_write("notes", "seed", "sample")).unwrap();
        store.get_as(&p, &seed.id).unwrap();
        assert_eq!(
            store.history_as(&p, Some("notes"), None, 10).unwrap().len(),
            1
        );
        store.changes_since(&p, None, Some("notes"), None).unwrap();
        let report = store.verify_as(&p, None);
        if role == Role::ExternalAgent {
            check(report, false);
        } else {
            assert_eq!(
                report.unwrap().head_hash == store.verify().unwrap().head_hash,
                role == Role::Owner
            );
        }
        let proposed = store.propose(&p, draft_write("notes", "proposal", "draft"));
        if role == Role::Auditor {
            check(proposed, false);
        } else {
            let result = proposed.unwrap();
            let (state, trust) = match role {
                Role::Agent => ("PROPOSED", TrustLevel::AgentDraft),
                Role::ExternalAgent => ("QUARANTINED", TrustLevel::Quarantined),
                _ => ("ACTIVE", TrustLevel::AgentDraft),
            };
            assert_eq!(
                (result.belief_state.as_str(), result.trust_level),
                (state, trust)
            );
        }
        let verified = store.write_verified(&p, draft_write("notes", "verified", "sample"));
        if reviewer {
            let result = verified.unwrap();
            assert_eq!(
                (result.belief_state.as_str(), result.trust_level),
                ("ACTIVE", TrustLevel::Verified)
            );
        } else {
            check(verified, false);
        }
        let held = store
            .propose(
                &principal(Role::ExternalAgent),
                draft_write("notes", "pending", "review"),
            )
            .unwrap();
        check(
            store.promote(&p, &held.id, TrustLevel::Verified, "review"),
            reviewer,
        );
        check(store.revoke(&p, &seed.id, "old"), reviewer);
        check(store.retract(&p, &held.id, "old"), reviewer);
        check(
            store.export_namespace(&p, "notes", "out".as_ref(), env._tmp.path()),
            role == Role::Owner,
        );
        let scoped = Principal {
            namespaces: vec!["other".into()],
            ..p
        };
        check(store.get_as(&scoped, &seed.id), false);
        check(store.verify_as(&scoped, Some("notes")), false);
        assert!(store
            .history_as(&scoped, None, None, 10)
            .unwrap()
            .is_empty());
    }
}

#[test]
fn pending_writes_cannot_reuse_active_state_or_override_trust() {
    let mut env = TestEnv::new();
    let store = &mut env.store;
    store.write(draft_write("notes", "repeat", "same")).unwrap();
    let agent = principal(Role::Agent);
    let repeat = || draft_write("notes", "repeat", "same");
    let pending = store.propose(&agent, repeat()).unwrap();
    assert_eq!(pending.belief_state, "PROPOSED");
    assert_eq!(store.propose(&agent, repeat()).unwrap().id, pending.id);
    for role in [Role::Agent, Role::ExternalAgent] {
        let mut req = draft_write("notes", "repeat", "same");
        req.force_trust = Some(TrustLevel::Verified);
        req.origin_kind = OriginKind::Web;
        let result = store.propose(&principal(role), req).unwrap();
        assert_eq!(result.belief_state, "QUARANTINED");
        assert_eq!(result.trust_level, TrustLevel::Quarantined);
    }
}

#[test]
fn external_rate_and_owner_only_breaker_bypass() {
    let mut env = TestEnv::new();
    let store = &mut env.store;
    assert_eq!(
        serde_json::from_str::<PolicyConfig>("{}")
            .unwrap()
            .external_agent_rate_limit_per_minute,
        30
    );
    store
        .set_policy(PolicyConfig {
            external_agent_rate_limit_per_minute: 1,
            ..Default::default()
        })
        .unwrap();
    let p = principal(Role::ExternalAgent);
    store
        .propose(&p, draft_write("notes", "first", "sample"))
        .unwrap();
    assert!(store
        .propose(&p, draft_write("notes", "second", "sample"))
        .unwrap_err()
        .to_string()
        .contains("rate limit"));
    store
        .set_policy(PolicyConfig {
            circuit_breaker_threshold: 1,
            anomaly_threshold: 0.0,
            ..Default::default()
        })
        .unwrap();
    let agent = principal(Role::Agent);
    let mut tainted = draft_write("notes", "tainted", "sample");
    tainted.taint = Some(true);
    let flagged = store.propose(&agent, tainted).unwrap();
    assert_eq!(flagged.belief_state, "QUARANTINED");
    for role in [
        Role::Orchestrator,
        Role::Agent,
        Role::ExternalAgent,
        Role::Owner,
    ] {
        check(
            store.propose(&principal(role), draft_write("notes", "next", "sample")),
            role == Role::Owner,
        );
    }
}

#[test]
fn legacy_tokens_and_tampered_records() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("tokens.json");
    let mut tokens = TokenStore::open(&path).unwrap();
    use Capability::*;
    let cases = [
        ("owner", "*", vec![Promote, WriteVerified], Role::Owner),
        ("borisoff-agent", "notes", vec![Read, Propose], Role::Agent),
        (
            "orchestrator",
            "notes",
            vec![Promote, WriteVerified],
            Role::Orchestrator,
        ),
        ("reviewer", "*", vec![Promote], Role::Orchestrator),
        ("writer", "*", vec![WriteVerified], Role::Orchestrator),
        ("auditor", "notes", vec![Read], Role::Auditor),
    ];
    for (id, ns, caps, role) in cases {
        tokens
            .add_token(id, id, vec![ns.into()], caps.clone(), None)
            .unwrap();
        let p = TokenStore::open(&path).unwrap().authenticate(id).unwrap();
        assert_eq!(p.role, role);
        assert_eq!(p.capabilities, caps);
    }
    assert!(!fs::read_to_string(&path).unwrap().contains("\"role\""));
    for ns in [vec![], vec!["*"], vec!["notes", "*"], vec!["notes"]] {
        let record = json!({"role":"external_agent","client_id":"test","token_hash":hash_token("fixture"),"namespaces":ns,"capabilities":["read","promote","write_verified","propose"]});
        fs::write(&path, json!({"tokens":[record]}).to_string()).unwrap();
        let result = TokenStore::open(&path).unwrap().authenticate("fixture");
        if ns == ["notes"] {
            assert_eq!(result.unwrap().capabilities, [Read, Propose]);
        } else {
            check(result, false);
        }
    }
}

#[test]
fn token_cli_defaults_and_restrictions() {
    let dir = tempdir().unwrap();
    let run = |op: &str, ns: &str, args: &[&str]| {
        Command::new(BIN)
            .args(["token", op, "--data-dir"])
            .arg(dir.path())
            .args([
                "--client-id",
                "test",
                "--namespace",
                ns,
                "--token-env",
                "TEST_INPUT",
            ])
            .env("TEST_INPUT", "fixture")
            .args(args)
            .output()
            .unwrap()
            .status
            .success()
    };
    for op in ["add", "rotate"] {
        assert!(!run(op, "notes", &[]));
        assert!(!run(op, "*", &["--role", "external_agent"]));
        assert!(!run(
            op,
            "notes",
            &["--role", "agent", "--capability", "promote"]
        ));
        assert!(run(op, "notes", &["--role", "external_agent"]));
        let p = TokenStore::open(dir.path().join("tokens.json"))
            .unwrap()
            .authenticate("fixture")
            .unwrap();
        assert_eq!(p.role, Role::ExternalAgent);
        assert_eq!(p.capabilities, [Capability::Read, Capability::Propose]);
    }
}

fn denied(response: Value) {
    assert!(response.to_string().contains("unauthorized"), "{response}");
}

fn note() -> Value {
    json!({"namespace":"notes","title":"Meeting","body":"weekly update","origin_kind":"agent"})
}

#[test]
fn stdio_agent_default_and_other_non_admins() {
    for (args, vars, role) in [
        (vec![], vec![], Role::Agent),
        (vec!["--stdio-role", "auditor"], vec![], Role::Auditor),
        (
            vec!["--stdio-role", "orchestrator"],
            vec![],
            Role::Orchestrator,
        ),
        (
            vec!["--stdio-role", "external_agent"],
            vec![("WARDMEM_STDIO_NAMESPACES", "notes,other")],
            Role::ExternalAgent,
        ),
        (vec!["--stdio-namespace", "notes"], vec![], Role::Agent),
    ] {
        let tmp = tempdir().unwrap();
        let root = tmp.path();
        let mut c = StdioClient::spawn(&root.join("vault"), &root.join("data"), root, &args, &vars);
        assert!(c.request("tools/list", json!({}))["result"]["tools"].is_array());
        assert!(c.call(
            "memory_search",
            json!({"query":"weekly","namespace":"notes"})
        )["hits"]
            .is_array());
        if !vars.is_empty() || args.contains(&"--stdio-namespace") {
            denied(c.call(
                "memory_search",
                json!({"query":"weekly","namespace":"private"}),
            ));
        }
        let verify = c.call("memory_verify", json!({}));
        if role == Role::ExternalAgent {
            denied(verify);
        } else {
            assert_eq!(verify["ok"], true);
        }
        let proposal = c.call("memory_propose", note());
        match role {
            Role::Auditor => denied(proposal),
            Role::ExternalAgent => assert_eq!(proposal["belief_state"], "QUARANTINED"),
            Role::Orchestrator => assert_eq!(proposal["belief_state"], "ACTIVE"),
            _ => assert_eq!(proposal["belief_state"], "PROPOSED", "{proposal}"),
        }
        if role == Role::Orchestrator {
            assert_eq!(c.call("memory_write", note())["trust_level"], "verified");
        } else {
            denied(c.call("memory_write", note()));
            denied(c.call(
                "memory_promote",
                json!({"id":"missing","to":"verified","reason":"test"}),
            ));
        }
        denied(c.call(
            "memory_export_md",
            json!({"namespace":"notes","out_dir":"export"}),
        ));
        denied(c.call("memory_reindex", json!({})));
        assert!(!c.stderr().contains("WARNING:"));
    }
}

#[test]
fn explicit_owner_warns_on_stderr_only() {
    for (args, vars) in [
        (vec!["--owner"], vec![]),
        (vec!["--trust-local-owner"], vec![]),
        (vec!["--stdio-role", "owner"], vec![]),
        (vec![], vec![("WARDMEM_STDIO_ROLE", "owner")]),
    ] {
        let tmp = tempdir().unwrap();
        let root = tmp.path();
        let mut c = StdioClient::spawn(&root.join("vault"), &root.join("data"), root, &args, &vars);
        assert_eq!(c.call("memory_write", note())["trust_level"], "verified");
        assert_eq!(c.call("memory_reindex", json!({}))["notes"], 1);
        assert!(c
            .stderr()
            .lines()
            .any(|line| line.starts_with("WARNING:") && line.contains("Owner")));
    }
}

#[test]
fn invalid_stdio_configuration_fails_closed() {
    let dir = tempdir().unwrap();
    TokenStore::open(dir.path().join("data/tokens.json"))
        .unwrap()
        .add_token(
            "fixture",
            "owner",
            vec!["*".into()],
            Role::Owner.default_capabilities(),
            None,
        )
        .unwrap();
    let mut client = StdioClient::spawn(
        &dir.path().join("vault"),
        &dir.path().join("data"),
        dir.path(),
        &["--token-env", "FOO"],
        &[("FOO", "fixture")],
    );
    assert_eq!(
        client.call("memory_write", note())["trust_level"],
        "verified"
    );
    assert!(!client.stderr().contains("WARNING:"));
    for args in [
        vec!["--token-env", "FOO", "--owner"],
        vec!["--token-env", "FOO", "--stdio-role", "agent"],
        vec!["--token-env", "FOO", "--stdio-namespace", "notes"],
        vec!["--owner", "--stdio-role", "agent"],
        vec!["--stdio-role", "unknown"],
        vec!["--stdio-role", "external_agent"],
        vec!["--stdio-role", "external_agent", "--stdio-namespace", "*"],
    ] {
        let out = Command::new(BIN)
            .env_remove("WARDMEM_STDIO_ROLE")
            .env_remove("WARDMEM_STDIO_NAMESPACES")
            .args(["serve", "--vault", "vault", "--data-dir", "data"])
            .args(&args)
            .env("FOO", "fixture")
            .current_dir(dir.path())
            .output()
            .unwrap();
        assert!(!out.status.success(), "{args:?}");
        assert!(out.stdout.is_empty());
    }
}
