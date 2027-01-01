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
    for (args, vars, role, ns) in [
        (vec![], vec![], Role::Agent, "default"),
        (
            vec!["--stdio-role", "auditor"],
            vec![],
            Role::Auditor,
            "default",
        ),
        (
            vec![],
            vec![("WARDMEM_STDIO_ROLE", "auditor")],
            Role::Auditor,
            "default",
        ),
        (
            vec!["--stdio-role", "orchestrator"],
            vec![],
            Role::Orchestrator,
            "default",
        ),
        (
            vec!["--stdio-role", "external_agent"],
            vec![("WARDMEM_STDIO_NAMESPACES", "notes,work")],
            Role::ExternalAgent,
            "work",
        ),
        (
            vec!["--stdio-namespace", "work"],
            vec![],
            Role::Agent,
            "work",
        ),
        (
            vec![],
            vec![("WARDMEM_STDIO_NAMESPACES", "work")],
            Role::Agent,
            "work",
        ),
        (
            vec!["--stdio-namespace", "notes", "--stdio-namespace", "work"],
            vec![],
            Role::Agent,
            "work",
        ),
        (vec!["--stdio-namespace", "*"], vec![], Role::Agent, "work"),
    ] {
        let scoped_note = |namespace: &str| {
            let mut value = note();
            value["namespace"] = json!(namespace);
            value
        };
        let tmp = tempdir().unwrap();
        let root = tmp.path();
        let mut c = StdioClient::spawn(&root.join("vault"), &root.join("data"), root, &args, &vars);
        assert!(c.request("tools/list", json!({}))["result"]["tools"].is_array());
        assert!(
            c.call("memory_search", json!({"query":"weekly","namespace":ns}))["hits"].is_array()
        );
        if !args.contains(&"*") {
            let other = if ns == "default" { "work" } else { "default" };
            denied(c.call("memory_propose", scoped_note(other)));
            denied(c.call("memory_search", json!({"query":"weekly","namespace":other})));
        }
        let verify = c.call("memory_verify", json!({}));
        if role == Role::ExternalAgent {
            denied(verify);
        } else {
            assert_eq!(verify["ok"], true);
        }
        let proposal = c.call("memory_propose", scoped_note(ns));
        match role {
            Role::Auditor => denied(proposal),
            Role::ExternalAgent => assert_eq!(proposal["belief_state"], "QUARANTINED"),
            Role::Orchestrator => assert_eq!(proposal["belief_state"], "ACTIVE"),
            _ => assert_eq!(proposal["belief_state"], "PROPOSED", "{proposal}"),
        }
        if role == Role::Orchestrator {
            assert_eq!(
                c.call("memory_write", scoped_note(ns))["trust_level"],
                "verified"
            );
        } else {
            denied(c.call("memory_write", scoped_note(ns)));
            denied(c.call(
                "memory_promote",
                json!({"id":"missing","to":"verified","reason":"test"}),
            ));
        }
        denied(c.call(
            "memory_export_md",
            json!({"namespace":ns,"out_dir":"export"}),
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

#[test]
fn invalid_environment_role_fails_closed() {
    let dir = tempdir().unwrap();
    for (role, args, expected) in [
        ("owner", vec![], "--stdio-role owner"),
        ("orchestrator", vec![], "--stdio-role orchestrator"),
        ("unknown", vec![], "accepts only"),
        ("auditor", vec!["--token-env", "FOO"], "--token-env"),
    ] {
        let out = Command::new(BIN)
            .env("WARDMEM_STDIO_ROLE", role)
            .env_remove("WARDMEM_STDIO_NAMESPACES")
            .args(["serve", "--vault", "vault", "--data-dir", "data"])
            .args(args)
            .current_dir(dir.path())
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("WARDMEM_STDIO_ROLE") && err.contains(expected),
            "{err}"
        );
    }
}

#[test]
fn external_reads_share_a_per_client_budget() {
    let mut env = TestEnv::new();
    let store = &mut env.store;
    assert_eq!(
        serde_json::from_str::<PolicyConfig>("{}")
            .unwrap()
            .external_agent_read_rate_limit_per_minute,
        60
    );
    store
        .set_policy(PolicyConfig {
            external_agent_read_rate_limit_per_minute: 1,
            ..Default::default()
        })
        .unwrap();
    let mut p = principal(Role::ExternalAgent);
    store.search_as(&p, Default::default()).unwrap();
    for err in [
        store.search_as(&p, Default::default()).unwrap_err(),
        store.changes_since(&p, None, None, None).unwrap_err(),
        store
            .history_as_filtered(&p, None, None, None, 10)
            .unwrap_err(),
        store
            .history_as_of(&p, None, None, None, 10, None)
            .unwrap_err(),
    ] {
        assert!(err.to_string().contains("rate limit"), "{err}");
    }
    p.client_id.push_str("-other");
    store.history_as_of(&p, None, None, None, 10, None).unwrap();
    store
        .set_policy(PolicyConfig {
            external_agent_read_rate_limit_per_minute: 0,
            ..Default::default()
        })
        .unwrap();
    store.changes_since(&p, None, None, None).unwrap();
}

#[test]
fn external_stdio_tools_share_read_limit() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();
    let data = root.join("data");
    PolicyConfig {
        external_agent_read_rate_limit_per_minute: 1,
        ..Default::default()
    }
    .save(&data)
    .unwrap();
    let mut c = StdioClient::spawn(
        &root.join("vault"),
        &data,
        root,
        &["--stdio-namespace", "work"],
        &[("WARDMEM_STDIO_ROLE", "external_agent")],
    );
    let query = json!({"namespace":"work","query":"weekly"});
    assert!(c.call("memory_search", query.clone())["hits"].is_array());
    for (tool, args) in [
        ("memory_search", query),
        ("changes_since", json!({"namespace":"work"})),
        ("memory_history", json!({"namespace":"work","id":"missing"})),
    ] {
        let response = c.call(tool, args);
        assert!(
            response.to_string().contains("rate limit"),
            "{tool}: {response}"
        );
    }
}
