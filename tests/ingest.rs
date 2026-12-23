//! @verifies REQ-0002, REQ-0003, REQ-0005, REQ-0006, REQ-0007, REQ-0008, REQ-0009, REQ-0010, REQ-0013, REQ-0019, REQ-0020, REQ-0021, REQ-0022, REQ-0023, REQ-0024, REQ-0026

#[path = "support/ingest.rs"]
mod fixtures;
mod support;

use fixtures::{LedgerStub, expect_reason, expect_status, post};

use std::{
    net::{SocketAddr, TcpListener},
    time::Duration,
};

use axum::Json;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use support::http::{Gateway, request, start_gateway, unused_address};

const FIRST_KEY: &str = "fixture-ingest-key-first";
const SECOND_KEY: &str = "fixture-ingest-key-second";
const VALID: &str = r#"{"schema_version":1,"repository":"github.com/example/project","commit":"0123456789abcdef0123456789abcdef01234567","execution_points":["pre-push"],"overall":"PASS","results":[{"id":"test","kind":"check","status":"WARN"}]}"#;
const RULE_IDENTITY: &str =
    r#""source":"github.com/example/rules","path":"rules/verify","id":"verify""#;
const RECEIPT: &str = r#"{"id":"0198b0a7-46a8-7000-8000-000000000001"}"#;
const RELEASE_COMMIT: &str = "0123456789ABCDEF0123456789ABCDEF01234567";
const RUN_ID: &str = "550e8400-E29B-41d4-a716-446655440000";
const COMMIT_LINKS: &str = "/v1/commit-links";
const PUSHES: &str = "/v1/pushes";

fn entry(sender: &str, key: &str) -> String {
    format!(
        "{sender}:{}",
        fixtures::hex(&Sha256::digest(key.as_bytes()))
    )
}

fn start_ingest(keys: &str, allowance: usize, body_limit: usize) -> Gateway {
    start_with_ledger(keys, allowance, body_limit, 1000, unused_address())
}

fn start_with_ledger(
    keys: &str,
    allowance: usize,
    body_limit: usize,
    timeout_ms: usize,
    ledger_address: SocketAddr,
) -> Gateway {
    start_gateway(body_limit, timeout_ms, |command| {
        command
            .env(
                "GATEWAY_LEDGER_URL",
                format!("http://{ledger_address}/unused?configuration=ignored"),
            )
            .env("GATEWAY_API_KEYS", keys)
            .env("GATEWAY_RATE_LIMIT_PER_MINUTE", allowance.to_string());
    })
}

fn submit(gateway: &Gateway, key: Option<&str>, headers: &str, body: &str) -> String {
    post(gateway.address, "/v1/attestations", key, headers, body)
}

#[test]
fn forwards_one_canonical_envelope_with_only_the_authenticated_sender() {
    let ledger = LedgerStub::reply(201, RECEIPT);
    let gateway = start_with_ledger(&entry("build", FIRST_KEY), 1, 1024, 1000, ledger.address);
    let response = submit(
        &gateway,
        Some(FIRST_KEY),
        "X-Sender: impersonator\r\nForwarded: for=192.0.2.1\r\nX-Request-Id: client-id\r\nContent-Type: text/plain\r\n",
        VALID,
    );
    expect_status(&response, 201);
    assert!(response.contains("\r\ncontent-type: application/json\r\n"));
    assert_eq!(response.split_once("\r\n\r\n").unwrap().1, RECEIPT);

    let (headers, body) = ledger.requests.try_recv().unwrap();
    assert_eq!(headers[0], "POST /v1/attestations HTTP/1.1");
    for header in &headers[1..] {
        let (name, _) = header.split_once(':').unwrap();
        assert!(
            matches!(
                name,
                "host" | "content-length" | "content-type" | "accept" | "x-request-id"
            ),
            "{header}"
        );
    }
    let request_id = response
        .lines()
        .find_map(|line| line.strip_prefix("x-request-id: "))
        .unwrap();
    assert_ne!(request_id, "client-id");
    assert!(
        headers
            .iter()
            .any(|header| header == &format!("x-request-id: {request_id}")),
        "{headers:?}"
    );
    assert!(
        headers
            .iter()
            .any(|header| header == "content-type: application/json")
    );
    let expected = format!(
        r#"{{"const":{{"sender":"build","auth_method":"api_key","attestation":{VALID}}}}}"#
    );
    let Json(expected) = Json::from_bytes(expected.as_bytes()).unwrap();
    let Json(body) = Json::from_bytes(&body).unwrap();
    assert!(
        jsonschema::validator_for(&expected)
            .unwrap()
            .is_valid(&body)
    );
    assert!(ledger.requests.try_recv().is_err());
}

fn with_rule(rule: &str) -> String {
    VALID.replace(
        r#""status":"WARN""#,
        &format!(r#""status":"WARN","rule":{rule}"#),
    )
}

#[test]
fn forwards_attestations_with_optional_commit_and_agent() {
    let ledger = LedgerStub::reply(201, RECEIPT);
    let gateway = start_with_ledger(&entry("Build", FIRST_KEY), 4, 4096, 1000, ledger.address);
    let commit = json!(RELEASE_COMMIT);
    let agent = json!(format!(" Agent {} ", "é".repeat(248)));
    for (points, commit, agent) in [
        (json!(["commit-msg"]), None, None),
        (json!(["pre-commit"]), None, Some(&agent)),
        (json!(["pre-push"]), Some(&commit), None),
        (
            json!(["pre-commit", "commit-msg", "pre-push"]),
            Some(&commit),
            Some(&agent),
        ),
    ] {
        let mut attestation: Value = serde_json::from_str(VALID).unwrap();
        attestation["repository"] = json!("GitHub.COM/Example/Project");
        attestation["execution_points"] = points;
        let fields = attestation.as_object_mut().unwrap();
        fields.remove("commit");
        if let Some(commit) = commit {
            fields.insert("commit".into(), commit.clone());
        }
        if let Some(agent) = agent {
            fields.insert("agent".into(), agent.clone());
        }
        let response = submit(&gateway, Some(FIRST_KEY), "", &attestation.to_string());
        expect_status(&response, 201);

        attestation["repository"] = json!("github.com/example/project");
        let (_, body) = ledger.requests.try_recv().unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({"sender": "Build", "auth_method": "api_key", "attestation": attestation})
        );
    }
    assert!(ledger.requests.try_recv().is_err());
}

#[test]
fn validates_and_preserves_optional_run_ids_on_attestations() {
    let ledger = LedgerStub::reply(201, RECEIPT);
    let gateway = start_with_ledger(&entry("Build", FIRST_KEY), 10, 1024, 1000, ledger.address);
    let mut attestation: Value = serde_json::from_str(VALID).unwrap();
    for invalid in [
        json!("not-a-uuid"),
        json!(format!("{RUN_ID}\n")),
        Value::Null,
    ] {
        attestation["run_id"] = invalid;
        expect_status(
            &submit(&gateway, Some(FIRST_KEY), "", &attestation.to_string()),
            400,
        );
    }
    assert!(ledger.requests.try_recv().is_err());
    attestation["run_id"] = json!(RUN_ID);
    expect_status(
        &submit(&gateway, Some(FIRST_KEY), "", &attestation.to_string()),
        201,
    );
    let (_, body) = ledger.requests.try_recv().unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({"sender": "Build", "auth_method": "api_key", "attestation": attestation})
    );
}

#[test]
fn validates_and_preserves_optional_result_durations() {
    let ledger = LedgerStub::reply(201, RECEIPT);
    let gateway = start_with_ledger(&entry("Build", FIRST_KEY), 20, 1024, 1000, ledger.address);
    let mut attestation: Value = serde_json::from_str(VALID).unwrap();
    let invalid = ["-1", "86400001", "1.5", "5.0", "1e3", "\"5\"", "null"];
    for duration in invalid {
        let body = serde_json::to_string(&attestation).unwrap().replace(
            r#""status":"WARN""#,
            &format!(r#""status":"WARN","duration_ms":{duration}"#),
        );
        expect_status(&submit(&gateway, Some(FIRST_KEY), "", &body), 400);
    }
    assert!(ledger.requests.try_recv().is_err());

    expect_status(
        &submit(&gateway, Some(FIRST_KEY), "", &attestation.to_string()),
        201,
    );
    let (_, body) = ledger.requests.try_recv().unwrap();
    assert!(!String::from_utf8_lossy(&body).contains("duration_ms"));

    for duration in [0, 1234, 86_400_000] {
        attestation["results"][0]["duration_ms"] = json!(duration);
        expect_status(
            &submit(&gateway, Some(FIRST_KEY), "", &attestation.to_string()),
            201,
        );
        let (_, body) = ledger.requests.try_recv().unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({"sender": "Build", "auth_method": "api_key", "attestation": attestation})
        );
    }
}

#[test]
fn validates_and_preserves_optional_contexts_at_any_execution_point() {
    let ledger = LedgerStub::reply(201, RECEIPT);
    let gateway = start_with_ledger(&entry("Build", FIRST_KEY), 10, 1024, 1000, ledger.address);
    let mut attestation: Value = serde_json::from_str(VALID).unwrap();
    for invalid in [
        json!(""),
        json!("a\0b"),
        json!("é".repeat(129)),
        json!(1),
        Value::Null,
    ] {
        attestation["context"] = invalid;
        expect_status(
            &submit(&gateway, Some(FIRST_KEY), "", &attestation.to_string()),
            400,
        );
    }
    assert!(ledger.requests.try_recv().is_err());
    for context in [" jdk 21 ".to_owned(), "é".repeat(128)] {
        attestation["context"] = json!(context);
        expect_status(
            &submit(&gateway, Some(FIRST_KEY), "", &attestation.to_string()),
            201,
        );
        let (_, body) = ledger.requests.try_recv().unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({"sender": "Build", "auth_method": "api_key", "attestation": attestation})
        );
    }
}

#[test]
fn forwards_api_key_commit_links_with_the_authenticated_sender_and_shared_allowance() {
    let ledger = LedgerStub::reply(201, "");
    let gateway = start_with_ledger(&entry("Build", FIRST_KEY), 1, 8192, 1000, ledger.address);
    let mut link = json!({
        "repository": "GitHub.COM/Example/Project",
        "commit": "a".repeat(64),
        "run_ids": (0..100)
            .map(|index| format!("550e8400-e29b-41d4-a716-{index:012x}"))
            .collect::<Vec<_>>(),
    });
    expect_status(
        &post(
            gateway.address,
            COMMIT_LINKS,
            Some(FIRST_KEY),
            "",
            &link.to_string(),
        ),
        201,
    );
    let (headers, body) = ledger.requests.try_recv().unwrap();
    assert_eq!(headers[0], "POST /v1/commit-links HTTP/1.1");
    link["repository"] = json!("github.com/example/project");
    link["sender"] = json!("Build");
    assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), link);
    expect_status(&submit(&gateway, Some(FIRST_KEY), "", VALID), 429);
    assert!(ledger.requests.try_recv().is_err());
}

#[test]
fn rejects_invalid_commit_links_before_delivery() {
    let ledger = LedgerStub::reply(201, "");
    let gateway = start_with_ledger(&entry("Build", FIRST_KEY), 20, 8192, 1000, ledger.address);
    let valid = json!({
        "repository": "github.com/example/project",
        "commit": RELEASE_COMMIT,
        "run_ids": [RUN_ID],
    });
    expect_status(&post(gateway.address, COMMIT_LINKS, None, "", "{"), 401);
    for (field, invalid) in [
        ("repository", json!("")),
        ("repository", json!("a".repeat(2049))),
        ("repository", json!("github.com/example/pro\0ject")),
        ("commit", json!("0123456")),
        ("commit", json!(format!("{RELEASE_COMMIT}\n"))),
        ("run_ids", json!([])),
        ("run_ids", json!(vec![RUN_ID; 101])),
        ("run_ids", json!(["not-a-uuid"])),
        ("run_ids", json!(RUN_ID)),
        ("sender", json!("impersonator")),
        ("execution_points", json!(["pre-commit"])),
    ] {
        let mut link = valid.clone();
        link[field] = invalid;
        expect_status(
            &post(
                gateway.address,
                COMMIT_LINKS,
                Some(FIRST_KEY),
                "",
                &link.to_string(),
            ),
            400,
        );
    }
    for invalid in [
        "{".to_owned(),
        valid
            .to_string()
            .replacen('{', r#"{"repository":"duplicate","#, 1),
    ] {
        expect_status(
            &post(gateway.address, COMMIT_LINKS, Some(FIRST_KEY), "", &invalid),
            400,
        );
    }
    expect_status(
        &post(
            gateway.address,
            COMMIT_LINKS,
            Some(FIRST_KEY),
            "",
            &" ".repeat(8193),
        ),
        413,
    );
    assert!(ledger.requests.try_recv().is_err());
}

#[test]
fn rejects_unexpected_commit_link_receipts() {
    let link = json!({
        "repository": "github.com/example/project",
        "commit": RELEASE_COMMIT,
        "run_ids": [RUN_ID],
    });
    for (status, body) in [(200, ""), (201, "{}")] {
        let ledger = LedgerStub::reply(status, body);
        let gateway = start_with_ledger(&entry("Build", FIRST_KEY), 1, 1024, 1000, ledger.address);
        expect_status(
            &post(
                gateway.address,
                COMMIT_LINKS,
                Some(FIRST_KEY),
                "",
                &link.to_string(),
            ),
            502,
        );
        assert!(ledger.requests.try_recv().is_ok());
        assert!(ledger.requests.try_recv().is_err());
    }
}

fn push_record() -> Value {
    json!({
        "repository": "GitHub.COM/Example/Project",
        "run_id": RUN_ID,
        "ref_updates": [
            {"ref": "refs/heads/main", "old": RELEASE_COMMIT, "new": "a".repeat(64)},
            {"ref": "refs/heads/topic", "old": null, "new": RELEASE_COMMIT},
        ],
        "commits": [
            {"commit": RELEASE_COMMIT, "run_ids": [RUN_ID, "550e8400-e29b-41d4-a716-446655440001"]},
            {"commit": "a".repeat(64), "run_ids": []},
        ],
        "truncated": true,
    })
}

#[test]
fn forwards_api_key_push_records_with_the_authenticated_sender_and_shared_allowance() {
    let ledger = LedgerStub::reply(201, "");
    let gateway = start_with_ledger(&entry("Build", FIRST_KEY), 1, 65536, 1000, ledger.address);
    let mut record = push_record();
    expect_status(
        &post(
            gateway.address,
            PUSHES,
            Some(FIRST_KEY),
            "",
            &record.to_string(),
        ),
        201,
    );
    let (headers, body) = ledger.requests.try_recv().unwrap();
    assert_eq!(headers[0], "POST /v1/pushes HTTP/1.1");
    record["repository"] = json!("github.com/example/project");
    record["sender"] = json!("Build");
    assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), record);
    expect_status(&submit(&gateway, Some(FIRST_KEY), "", VALID), 429);
    assert!(ledger.requests.try_recv().is_err());
}

#[test]
fn admits_push_records_without_a_run_id_from_an_api_key_without_execution_points() {
    let ledger = LedgerStub::reply(201, "");
    let gateway = start_with_ledger(&entry("Build", FIRST_KEY), 2, 65536, 1000, ledger.address);
    let mut record = push_record();
    record.as_object_mut().unwrap().remove("run_id");
    expect_status(
        &post(
            gateway.address,
            PUSHES,
            Some(FIRST_KEY),
            "",
            &record.to_string(),
        ),
        201,
    );
    let (_, body) = ledger.requests.try_recv().unwrap();
    assert!(
        serde_json::from_slice::<Value>(&body)
            .unwrap()
            .get("run_id")
            .is_none()
    );
}

#[test]
fn rejects_invalid_push_records_before_delivery() {
    let ledger = LedgerStub::reply(201, "");
    let gateway = start_with_ledger(
        &entry("Build", FIRST_KEY),
        100,
        65_536,
        1000,
        ledger.address,
    );
    expect_status(&post(gateway.address, PUSHES, None, "", "{"), 401);
    let update = json!({"ref": "refs/heads/main", "old": null, "new": RELEASE_COMMIT});
    let commit = json!({"commit": RELEASE_COMMIT, "run_ids": [RUN_ID]});
    let mut invalid = vec![
        ("repository", json!("")),
        ("repository", json!("a".repeat(2049))),
        ("repository", json!("github.com/example/pro\0ject")),
        ("run_id", json!("not-a-uuid")),
        ("ref_updates", json!([])),
        ("ref_updates", json!(vec![update.clone(); 21])),
        (
            "ref_updates",
            json!([{"ref": "", "old": null, "new": RELEASE_COMMIT}]),
        ),
        (
            "ref_updates",
            json!([{"ref": "refs/a\0b", "old": null, "new": RELEASE_COMMIT}]),
        ),
        ("ref_updates", json!([{"ref": "r", "new": RELEASE_COMMIT}])),
        (
            "ref_updates",
            json!([{"ref": "r", "old": "0123456", "new": RELEASE_COMMIT}]),
        ),
        (
            "ref_updates",
            json!([{"ref": "r", "old": null, "new": null}]),
        ),
        (
            "ref_updates",
            json!([{"ref": "r", "old": null, "new": RELEASE_COMMIT, "extra": 1}]),
        ),
        ("commits", json!([])),
        ("commits", json!(vec![commit.clone(); 101])),
        ("commits", json!([{"commit": "0123456", "run_ids": []}])),
        ("commits", json!([{"commit": RELEASE_COMMIT}])),
        (
            "commits",
            json!([{"commit": RELEASE_COMMIT, "run_ids": vec![RUN_ID; 101]}]),
        ),
        (
            "commits",
            json!([{"commit": RELEASE_COMMIT, "run_ids": ["not-a-uuid"]}]),
        ),
        (
            "commits",
            json!(vec![
                json!({"commit": RELEASE_COMMIT, "run_ids": vec![RUN_ID; 100]});
                11
            ]),
        ),
        ("truncated", json!("true")),
        ("sender", json!("impersonator")),
    ];
    invalid.push(("unknown", json!(1)));
    for (field, value) in invalid {
        let mut record = push_record();
        record[field] = value;
        expect_status(
            &post(
                gateway.address,
                PUSHES,
                Some(FIRST_KEY),
                "",
                &record.to_string(),
            ),
            400,
        );
    }
    let mut missing = push_record();
    missing.as_object_mut().unwrap().remove("truncated");
    let duplicate = push_record()
        .to_string()
        .replacen('{', r#"{"repository":"duplicate","#, 1);
    for body in ["{".to_owned(), missing.to_string(), duplicate] {
        expect_status(
            &post(gateway.address, PUSHES, Some(FIRST_KEY), "", &body),
            400,
        );
    }
    let small = start_with_ledger(&entry("Build", FIRST_KEY), 1, 1024, 1000, ledger.address);
    expect_status(
        &post(
            small.address,
            PUSHES,
            Some(FIRST_KEY),
            "",
            &" ".repeat(1025),
        ),
        413,
    );
    assert!(ledger.requests.try_recv().is_err());
}

#[test]
fn admits_the_most_run_ids_a_push_record_may_carry() {
    let ledger = LedgerStub::reply(201, "");
    let gateway = start_with_ledger(&entry("Build", FIRST_KEY), 5, 65_536, 1000, ledger.address);
    let mut record = push_record();
    record["commits"] = json!(vec![
        json!({"commit": RELEASE_COMMIT, "run_ids": vec![RUN_ID; 100]});
        10
    ]);
    expect_status(
        &post(
            gateway.address,
            PUSHES,
            Some(FIRST_KEY),
            "",
            &record.to_string(),
        ),
        201,
    );
    record["repository"] = json!("github.com/example/project");
    record["sender"] = json!("Build");
    let (_, body) = ledger.requests.try_recv().unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), record);
}

#[test]
fn maps_each_ledger_outcome_of_a_push_record() {
    let record = push_record().to_string();
    for (status, body, expected) in [
        (200, "", 502),
        (201, "{}", 502),
        (400, "", 502),
        (500, "", 503),
    ] {
        let ledger = LedgerStub::reply(status, body);
        let gateway = start_with_ledger(&entry("Build", FIRST_KEY), 1, 65536, 1000, ledger.address);
        expect_status(
            &post(gateway.address, PUSHES, Some(FIRST_KEY), "", &record),
            expected,
        );
        assert!(ledger.requests.try_recv().is_ok());
        assert!(ledger.requests.try_recv().is_err());
    }
    let unreachable =
        start_with_ledger(&entry("Build", FIRST_KEY), 1, 65536, 1000, unused_address());
    expect_status(
        &post(unreachable.address, PUSHES, Some(FIRST_KEY), "", &record),
        503,
    );
    let delay = Duration::from_millis(400);
    let slow = LedgerStub::start(201, String::new(), String::new(), delay, Duration::ZERO);
    let gateway = start_with_ledger(&entry("Build", FIRST_KEY), 1, 65536, 150, slow.address);
    expect_status(
        &post(gateway.address, PUSHES, Some(FIRST_KEY), "", &record),
        504,
    );
}

#[test]
fn rejects_api_key_attestations_without_exclusively_git_hook_points() {
    let ledger = LedgerStub::reply(201, RECEIPT);
    let gateway = start_with_ledger(&entry("build", FIRST_KEY), 5, 1024, 1000, ledger.address);
    let mut attestation: Value = serde_json::from_str(VALID).unwrap();
    for points in [
        json!(["check"]),
        json!(["pre-push", "check"]),
        json!(["unknown"]),
        json!([]),
    ] {
        attestation["execution_points"] = points;
        expect_status(
            &submit(&gateway, Some(FIRST_KEY), "", &attestation.to_string()),
            403,
        );
    }
    attestation
        .as_object_mut()
        .unwrap()
        .remove("execution_points");
    expect_status(
        &submit(&gateway, Some(FIRST_KEY), "", &attestation.to_string()),
        403,
    );
    let limited = submit(&gateway, Some(FIRST_KEY), "", VALID);
    expect_status(&limited, 429);
    assert!(limited.contains("\r\nretry-after: "));
    assert!(ledger.requests.try_recv().is_err());
}

#[test]
fn rejects_api_keys_on_registration_and_fact_routes_before_checking_the_body() {
    let paths = [
        "/v1/rule-registrations",
        "/v1/rule-set-registrations",
        "/v1/target-registrations",
        "/v1/facts/releases",
        "/v1/facts/deployments",
    ];
    let ledger = LedgerStub::reply(201, RECEIPT);
    let gateway = start_with_ledger(
        &entry("build", FIRST_KEY),
        paths.len(),
        VALID.len(),
        1000,
        ledger.address,
    );
    let oversized = " ".repeat(VALID.len() + 1);
    for path in paths {
        expect_status(&post(gateway.address, path, None, "", &oversized), 401);
        expect_status(
            &post(gateway.address, path, Some(FIRST_KEY), "", &oversized),
            403,
        );
    }
    let limited = submit(&gateway, Some(FIRST_KEY), "", VALID);
    expect_status(&limited, 429);
    assert!(limited.contains("\r\nretry-after: "));
    assert!(ledger.requests.try_recv().is_err());
}

#[test]
fn rejects_invalid_optional_attestation_fields_before_forwarding() {
    let ledger = LedgerStub::reply(201, RECEIPT);
    let gateway = start_with_ledger(&entry("build", FIRST_KEY), 20, 4096, 1000, ledger.address);
    let mut attestation: Value = serde_json::from_str(VALID).unwrap();
    attestation.as_object_mut().unwrap().remove("commit");
    for points in [json!(["check"]), json!(["pre-push", "check"])] {
        attestation["execution_points"] = points;
        let response = submit(&gateway, Some(FIRST_KEY), "", &attestation.to_string());
        expect_status(&response, 400);
    }

    attestation["execution_points"] = json!(["pre-push"]);
    for commit in [
        json!(""),
        json!("0123456789abcdef"),
        json!("g".repeat(40)),
        json!("a".repeat(41)),
        json!(format!("{RELEASE_COMMIT}\n")),
        Value::Null,
    ] {
        attestation["commit"] = commit;
        let response = submit(&gateway, Some(FIRST_KEY), "", &attestation.to_string());
        expect_status(&response, 400);
    }
    attestation.as_object_mut().unwrap().remove("commit");
    for agent in [
        json!(""),
        json!("a\0b"),
        json!("é".repeat(257)),
        json!(1),
        Value::Null,
    ] {
        attestation["agent"] = agent;
        let response = submit(&gateway, Some(FIRST_KEY), "", &attestation.to_string());
        expect_status(&response, 400);
    }
    attestation.as_object_mut().unwrap().remove("agent");
    attestation["unknown"] = json!(true);
    let response = submit(&gateway, Some(FIRST_KEY), "", &attestation.to_string());
    expect_status(&response, 400);
    assert!(ledger.requests.try_recv().is_err());
}

#[test]
fn forwards_rule_identity_and_versioned_metadata_unchanged() {
    let ledger = LedgerStub::reply(201, RECEIPT);
    let gateway = start_with_ledger(&entry("build", FIRST_KEY), 4, 1024, 1000, ledger.address);
    for rule in [
        format!("{{{RULE_IDENTITY}}}"),
        format!(r#"{{{RULE_IDENTITY},"version":"0.12","digest":"fixture-digest"}}"#),
        format!(
            r#"{{{RULE_IDENTITY},"version":"1.2.3","digest":"v1:sha256:{}"}}"#,
            "a".repeat(64)
        ),
        format!(
            r#"{{{RULE_IDENTITY},"version":"1.2.0","digest":"v2:sha256:{}"}}"#,
            "b".repeat(64)
        ),
    ] {
        let attestation = with_rule(&rule);
        expect_status(&submit(&gateway, Some(FIRST_KEY), "", &attestation), 201);

        let (_, body) = ledger.requests.try_recv().unwrap();
        let expected = format!(
            r#"{{"const":{{"sender":"build","auth_method":"api_key","attestation":{attestation}}}}}"#
        );
        let Json(expected) = Json::from_bytes(expected.as_bytes()).unwrap();
        let Json(body) = Json::from_bytes(&body).unwrap();
        assert!(
            jsonschema::validator_for(&expected)
                .unwrap()
                .is_valid(&body)
        );
    }
    assert!(ledger.requests.try_recv().is_err());
}

#[test]
fn rejects_invalid_rule_metadata_before_forwarding() {
    let ledger = LedgerStub::reply(201, RECEIPT);
    let gateway = start_with_ledger(&entry("build", FIRST_KEY), 30, 2048, 1000, ledger.address);
    let oversized_source = "x".repeat(257);
    let oversized_path = "x".repeat(257);
    let oversized_id = "x".repeat(129);
    let oversized_version_major = "1".repeat(63);
    let oversized_digest = "x".repeat(129);

    for rule in [
        "null".into(),
        r#"{"path":"rules/verify","id":"verify"}"#.into(),
        format!(r#"{{{RULE_IDENTITY},"extra":"unknown"}}"#),
        format!(r#"{{{RULE_IDENTITY},"version":"1.2"}}"#),
        format!(r#"{{{RULE_IDENTITY},"digest":"fixture-digest"}}"#),
        format!(r#"{{{RULE_IDENTITY},"version":"01.2","digest":"fixture-digest"}}"#),
        format!(r#"{{{RULE_IDENTITY},"version":"1.2\n","digest":"fixture-digest"}}"#),
        format!(r#"{{{RULE_IDENTITY},"version":"1.2.3\n","digest":"fixture-digest"}}"#),
        format!(r#"{{{RULE_IDENTITY},"version":"1.2.","digest":"fixture-digest"}}"#),
        format!(r#"{{{RULE_IDENTITY},"version":"1.2.03","digest":"fixture-digest"}}"#),
        format!(r#"{{{RULE_IDENTITY},"version":"1.2.3.4","digest":"fixture-digest"}}"#),
        format!(
            r#"{{{RULE_IDENTITY},"version":"{oversized_version_major}.0","digest":"fixture-digest"}}"#
        ),
        format!(
            r#"{{{RULE_IDENTITY},"version":"{oversized_version_major}.0.0","digest":"fixture-digest"}}"#
        ),
        format!(r#"{{{RULE_IDENTITY},"version":"1.2","digest":"{oversized_digest}"}}"#),
        format!(r#"{{{RULE_IDENTITY},"version":"1.2","digest":""}}"#),
        format!(r#"{{{RULE_IDENTITY},"version":"1.2","digest":"fixture\u0000digest"}}"#),
        format!(r#"{{"source":"{oversized_source}","path":"rules/verify","id":"verify"}}"#),
        format!(
            r#"{{"source":"github.com/example/rules","path":"{oversized_path}","id":"verify"}}"#
        ),
        format!(
            r#"{{"source":"github.com/example/rules","path":"rules/verify","id":"{oversized_id}"}}"#
        ),
    ] {
        let response = submit(&gateway, Some(FIRST_KEY), "", &with_rule(&rule));
        assert!(response.starts_with("HTTP/1.1 400 "), "{rule}: {response}");
        expect_status(&response, 400);
    }
    assert!(ledger.requests.try_recv().is_err());
}

fn bound_rule_set() -> Value {
    json!({
        "source": "github.com/example/rules",
        "path": "rules/verify",
        "id": "verify",
        "version": "0.12",
        "execution_points": ["check", "pre-push"],
    })
}

#[test]
fn forwards_bound_rule_sets_unchanged_when_present() {
    let ledger = LedgerStub::reply(201, RECEIPT);
    let gateway = start_with_ledger(&entry("build", FIRST_KEY), 4, 4096, 1000, ledger.address);
    let mut attestation: Value = serde_json::from_str(VALID).unwrap();
    attestation["execution_points"] = json!(["pre-push"]);
    let mut local_set = bound_rule_set();
    local_set["source"] = attestation["repository"].clone();
    local_set["path"] = json!(".");
    local_set["execution_points"] = json!(["check"]);

    let mut empty = attestation.clone();
    empty["rule_sets"] = json!([]);
    let mut populated = attestation.clone();
    populated["rule_sets"] = json!([bound_rule_set(), local_set]);
    let mut patch_set = bound_rule_set();
    patch_set["version"] = json!("1.2.3");
    let mut patch_versions = attestation.clone();
    patch_versions["rule_sets"] = json!([patch_set]);

    for payload in [attestation, empty, populated, patch_versions] {
        expect_status(
            &submit(&gateway, Some(FIRST_KEY), "", &payload.to_string()),
            201,
        );
        let (_, body) = ledger.requests.try_recv().unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({"sender": "build", "auth_method": "api_key", "attestation": payload}),
        );
    }
    assert!(ledger.requests.try_recv().is_err());
}

#[test]
fn rejects_malformed_or_oversized_rule_set_bindings_before_forwarding() {
    let ledger = LedgerStub::reply(201, RECEIPT);
    let gateway = start_with_ledger(
        &entry("build", FIRST_KEY),
        40,
        32 * 1024,
        1000,
        ledger.address,
    );
    let mut attestation: Value = serde_json::from_str(VALID).unwrap();
    let binding = bound_rule_set();
    let mut invalid_bindings = vec![json!(null)];
    for field in binding.as_object().unwrap().keys() {
        let mut incomplete = binding.clone();
        incomplete.as_object_mut().unwrap().remove(field);
        invalid_bindings.push(incomplete);
    }
    for (field, value) in [
        ("source", json!("github.com:443/example/rules")),
        ("source", json!("https://github.com/example/rules")),
        ("source", json!(format!("github.com/{}", "x".repeat(246)))),
        ("path", json!("../rules")),
        ("path", json!("x".repeat(257))),
        ("id", json!("")),
        ("id", json!("x".repeat(129))),
        ("version", json!("01.2")),
        ("version", json!("1.2\n")),
        ("version", json!("1.2.")),
        ("version", json!("1.2.03")),
        ("version", json!("1.2.3.4")),
        ("version", json!(format!("{}.0", "1".repeat(63)))),
        ("version", json!(format!("{}.0.0", "1".repeat(62)))),
        ("execution_points", json!([])),
        ("execution_points", json!(vec!["check"; 65])),
        ("execution_points", json!(["x".repeat(129)])),
        ("execution_points", json!([""])),
        ("execution_points", json!(["check\0"])),
        ("execution_points", json!("check")),
        ("extra", json!(true)),
    ] {
        let mut invalid = binding.clone();
        invalid[field] = value;
        invalid_bindings.push(invalid);
    }
    let mut invalid_lists = vec![json!(null), binding.clone(), json!(vec![binding; 101])];
    invalid_lists.extend(invalid_bindings.into_iter().map(|entry| json!([entry])));
    for rule_sets in invalid_lists {
        attestation["rule_sets"] = rule_sets;
        expect_status(
            &submit(&gateway, Some(FIRST_KEY), "", &attestation.to_string()),
            400,
        );
    }
    assert!(ledger.requests.try_recv().is_err());
}

#[test]
fn maps_ledger_failure_statuses_and_logs_unexpected_responses_without_documents() {
    for (ledger_status, ledger_body, gateway_status) in [
        (500, "upstream diagnostic", 503),
        (503, "upstream diagnostic", 503),
        (400, "upstream diagnostic", 502),
        (200, RECEIPT, 502),
        (0, "upstream diagnostic", 502),
        (201, "upstream diagnostic", 502),
        (201, r#"{"id":"upstream diagnostic"}"#, 502),
        (
            201,
            r#"{"id":"0198b0a7-46a8-7000-8000-000000000001","extra":"detail"}"#,
            502,
        ),
    ] {
        let ledger = LedgerStub::reply(ledger_status, ledger_body);
        let gateway = start_with_ledger(&entry("build", FIRST_KEY), 1, 1024, 1000, ledger.address);
        let response = submit(&gateway, Some(FIRST_KEY), "", VALID);
        expect_status(&response, gateway_status);
        let logs = gateway.stop();
        if gateway_status == 502 {
            assert!(
                logs.contains("unexpected ledger status")
                    || logs.contains("invalid ledger creation receipt")
                    || logs.contains("unreadable ledger response"),
                "{logs}"
            );
        }
        assert!(!logs.contains("github.com/example/project"));
        assert!(!logs.contains("upstream diagnostic"));
        assert!(ledger.requests.try_recv().is_ok());
        assert!(ledger.requests.try_recv().is_err());
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let gateway = start_with_ledger(
        &entry("build", FIRST_KEY),
        1,
        1024,
        1000,
        listener.local_addr().unwrap(),
    );
    drop(listener);
    expect_status(&submit(&gateway, Some(FIRST_KEY), "", VALID), 503);
}

#[test]
fn classifies_redirects_as_unexpected_without_following_them() {
    let target = LedgerStub::reply(201, RECEIPT);
    let ledger = LedgerStub::start(
        307,
        format!("Location: http://{}/v1/attestations\r\n", target.address),
        String::new(),
        Duration::ZERO,
        Duration::ZERO,
    );
    let gateway = start_with_ledger(&entry("build", FIRST_KEY), 1, 1024, 1000, ledger.address);
    expect_status(&submit(&gateway, Some(FIRST_KEY), "", VALID), 502);
    assert!(ledger.requests.try_recv().is_ok());
    assert!(target.requests.try_recv().is_err());
}

#[test]
fn times_out_while_waiting_for_ledger_headers_or_the_creation_receipt() {
    let delay = Duration::from_millis(400);
    for (before_headers, before_body) in [(delay, Duration::ZERO), (Duration::ZERO, delay)] {
        let ledger = LedgerStub::start(
            201,
            String::new(),
            RECEIPT.into(),
            before_headers,
            before_body,
        );
        let gateway = start_with_ledger(&entry("build", FIRST_KEY), 1, 1024, 150, ledger.address);
        expect_status(&submit(&gateway, Some(FIRST_KEY), "", VALID), 504);
        assert!(ledger.requests.try_recv().is_ok());
    }
}

#[test]
fn rejected_and_incomplete_requests_never_reach_the_ledger() {
    let ledger = LedgerStub::reply(201, RECEIPT);
    let limit = VALID.len() + 32;
    let gateway = start_with_ledger(&entry("build", FIRST_KEY), 3, limit, 150, ledger.address);
    expect_status(&submit(&gateway, None, "", VALID), 401);
    expect_status(
        &submit(&gateway, Some(FIRST_KEY), "", &"x".repeat(limit + 1)),
        413,
    );
    let impersonation = VALID.replace(
        "\"overall\":\"PASS\",",
        "\"overall\":\"PASS\",\"sender\":\"x\",",
    );
    expect_reason(
        &submit(&gateway, Some(FIRST_KEY), "", &impersonation),
        400,
        "invalid_document",
    );
    let incomplete = request(
        gateway.address,
        &format!(
            "POST /v1/attestations HTTP/1.1\r\nHost: test\r\nConnection: close\r\nAuthorization: Bearer {FIRST_KEY}\r\nContent-Length: 3\r\n\r\n{{"
        ),
    );
    expect_reason(&incomplete, 408, "request_timeout");
    expect_status(&submit(&gateway, Some(FIRST_KEY), "", VALID), 429);
    assert!(ledger.requests.try_recv().is_err());
}

#[test]
fn authenticates_before_rate_and_checks_size_before_schema() {
    let keys = entry("build", FIRST_KEY);
    let gateway = start_ingest(&keys, 2, VALID.len());
    let oversized = "x".repeat(VALID.len() + 1);

    let missing = submit(&gateway, None, "", &oversized);
    expect_status(&missing, 401);
    assert!(missing.contains("\r\nwww-authenticate: Bearer\r\n"));
    expect_status(&submit(&gateway, Some(SECOND_KEY), "", "{"), 401);
    expect_status(&submit(&gateway, Some(FIRST_KEY), "", &oversized), 413);
    expect_status(&submit(&gateway, Some(FIRST_KEY), "", "{"), 400);

    for body in ["{", &oversized, VALID] {
        let limited = submit(&gateway, Some(FIRST_KEY), "", body);
        expect_status(&limited, 429);
        let seconds: u64 = limited
            .lines()
            .find_map(|line| line.strip_prefix("retry-after: "))
            .expect("rate-limit response has Retry-After")
            .parse()
            .expect("Retry-After is a whole number of seconds");
        assert!((1..=60).contains(&seconds));
    }
    expect_status(&submit(&gateway, None, "", &oversized), 401);
}

#[test]
fn accepts_both_rotation_keys_and_limits_each_key_and_instance_independently() {
    let ledger = LedgerStub::reply(201, RECEIPT);
    let keys = format!(
        "{},{}",
        entry("build", FIRST_KEY),
        entry("build", SECOND_KEY)
    );
    let gateway = start_with_ledger(&keys, 1, 1024, 1000, ledger.address);
    let peer = start_with_ledger(&keys, 1, 1024, 1000, ledger.address);
    let rotated = start_with_ledger(&entry("build", SECOND_KEY), 1, 1024, 1000, ledger.address);

    expect_status(&submit(&gateway, Some(FIRST_KEY), "", VALID), 201);
    expect_status(
        &submit(
            &gateway,
            Some(FIRST_KEY),
            "Forwarded: for=192.0.2.1\r\nX-Forwarded-For: 192.0.2.2\r\n",
            VALID,
        ),
        429,
    );
    expect_status(&submit(&gateway, Some(SECOND_KEY), "", VALID), 201);
    expect_status(&submit(&peer, Some(FIRST_KEY), "", VALID), 201);
    expect_status(&submit(&rotated, Some(FIRST_KEY), "", VALID), 401);
    expect_status(&submit(&rotated, Some(SECOND_KEY), "", VALID), 201);
}

#[test]
fn authentication_uses_constant_time_digest_comparison_and_selection() {
    // Response timing cannot reliably distinguish how the digests are compared.
    let source = include_str!("../src/ingest.rs");
    let authentication = source
        .split_once("fn authenticate(")
        .unwrap()
        .1
        .split_once("fn bearer_key(")
        .unwrap()
        .0;
    assert!(authentication.contains("active.key.hash.ct_eq(&hash)"));
    assert!(authentication.contains("u64::conditional_select"));
}

#[test]
fn rejects_malformed_credentials_and_omits_credentials_from_output() {
    let ledger = LedgerStub::reply(201, RECEIPT);
    let keys = entry("build", FIRST_KEY);
    let gateway = start_with_ledger(&keys, 2, 1024, 1000, ledger.address);
    for auth in [
        format!("Authorization: Basic {FIRST_KEY}\r\n"),
        format!("Authorization: Bearer {FIRST_KEY}\r\nAuthorization: Bearer {SECOND_KEY}\r\n"),
        format!("Authorization: Bearer {SECOND_KEY}\r\n"),
    ] {
        let response = submit(&gateway, None, &auth, VALID);
        expect_status(&response, 401);
        assert!(!response.contains(FIRST_KEY) && !response.contains(SECOND_KEY));
    }
    let unauthenticated = submit(
        &gateway,
        None,
        &format!("X-Forwarded-Authorization: Bearer {FIRST_KEY}\r\n"),
        VALID,
    );
    expect_status(&unauthenticated, 401);
    let invalid = submit(
        &gateway,
        Some(FIRST_KEY),
        &format!("X-Request-Id: {FIRST_KEY}\r\n"),
        &format!(r#"{{"sender":"{FIRST_KEY}"}}"#),
    );
    expect_status(&invalid, 400);
    assert!(!invalid.contains(FIRST_KEY));
    let valid = submit(
        &gateway,
        None,
        &format!("Authorization: bEaReR  {FIRST_KEY}\r\n"),
        VALID,
    );
    expect_status(&valid, 201);
    assert!(!valid.contains(FIRST_KEY));
    let limited = submit(&gateway, Some(FIRST_KEY), "", VALID);
    expect_status(&limited, 429);
    assert!(!limited.contains(FIRST_KEY));
    let logs = gateway.stop().to_ascii_lowercase();
    assert!(logs.contains("request completed"));
    assert!(!logs.contains(FIRST_KEY) && !logs.contains(SECOND_KEY));
    assert!(!logs.contains(&keys));
    assert!(!logs.contains("authorization"));
}

#[test]
fn rejects_invalid_attestation_shapes_and_bounds() {
    let ledger = LedgerStub::reply(201, RECEIPT);
    let gateway = start_with_ledger(
        &entry("build", FIRST_KEY),
        60,
        128 * 1024,
        1000,
        ledger.address,
    );
    let too_many_results = vec![r#"{"id":"test","kind":"check","status":"PASS"}"#; 1025].join(",");
    for invalid in [
        VALID.replacen('{', r#"{"sender":"build","#, 1),
        VALID.replacen('{', r#"{"auth_method":"github_oidc","#, 1),
        VALID.replacen('{', r#"{"ci_run_url":"https://example.com/run","#, 1),
        VALID.replace(r#""id":"test""#, r#""id":"test","details":"extra""#),
        VALID.replace(r#""schema_version":1,"#, ""),
        VALID.replace(r#""schema_version":1"#, r#""schema_version":"1""#),
        VALID.replace(r#""schema_version":1"#, r#""schema_version":2147483648"#),
        VALID.replace(r#""overall":"PASS""#, r#""overall":"WARN""#),
        VALID.replace(r#""kind":"check""#, r#""kind":"unknown""#),
        VALID.replace(r#""status":"WARN""#, r#""status":"unknown""#),
        VALID.replace(r#"["pre-push"]"#, r#""pre-push""#),
        VALID.replace(
            r#"["pre-push"]"#,
            &format!("[{}]", [r#""pre-push""#; 65].join(",")),
        ),
        VALID.replace("pre-push", &"x".repeat(129)),
        VALID.replace("github.com/example/project", &"x".repeat(2049)),
        VALID.replace(
            "github.com/example/project",
            r"github.com/example/pro\u0000ject",
        ),
        VALID.replace(r#""id":"test""#, r#""id":"te\u0000st""#),
        VALID.replace("0123456789abcdef0123456789abcdef01234567", &"x".repeat(65)),
        VALID.replace(r#""id":"test""#, &format!(r#""id":"{}""#, "x".repeat(513))),
        VALID.replace(
            r#"{"id":"test","kind":"check","status":"WARN"}"#,
            &too_many_results,
        ),
        format!("{VALID}{{}}"),
    ] {
        expect_status(&submit(&gateway, Some(FIRST_KEY), "", &invalid), 400);
    }
    for (overall, kind, status) in [
        ("PASS", "check", "PASS"),
        ("FAIL", "review", "FAIL"),
        ("ERROR", "integrity", "ERROR"),
        ("PASS", "review", "NOT_RUN"),
        ("PASS", "review", "WARN"),
    ] {
        let valid = VALID
            .replace(r#""overall":"PASS""#, &format!(r#""overall":"{overall}""#))
            .replace(r#""kind":"check""#, &format!(r#""kind":"{kind}""#))
            .replace(r#""status":"WARN""#, &format!(r#""status":"{status}""#));
        expect_status(&submit(&gateway, Some(FIRST_KEY), "", &valid), 201);
    }
}

#[test]
fn applies_the_body_limit_to_chunked_ingest_and_refuses_other_methods() {
    let gateway = start_ingest(&entry("build", FIRST_KEY), 1, 3);
    let method = request(
        gateway.address,
        "GET /v1/attestations HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n",
    );
    expect_status(&method, 405);
    assert!(method.contains("\r\nallow: POST\r\n"));
    let chunked = request(
        gateway.address,
        &format!(
            "POST /v1/attestations HTTP/1.1\r\nHost: test\r\nAuthorization: Bearer {FIRST_KEY}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n"
        ),
    );
    expect_status(&chunked, 413);
}

#[test]
fn invalid_ingest_configuration_fails_without_echoing_the_input() {
    let duplicate = format!(
        "{},{}",
        entry("first", FIRST_KEY),
        entry("second", FIRST_KEY)
    );
    for (variable, value) in [
        ("GATEWAY_API_KEYS", format!("build:{FIRST_KEY}")),
        ("GATEWAY_API_KEYS", format!("bad label:{}", "0".repeat(64))),
        ("GATEWAY_API_KEYS", duplicate),
        ("GATEWAY_RATE_LIMIT_PER_MINUTE", "0".to_owned()),
        ("GATEWAY_POLICY_MAX_POLICIES", "0".to_owned()),
        ("GATEWAY_POLICY_MAX_CLASSES", "0".to_owned()),
        ("GATEWAY_POLICY_MAX_ASSIGNMENTS", "0".to_owned()),
        ("GATEWAY_POLICY_MAX_STAGES", "0".to_owned()),
        ("GATEWAY_POLICY_MAX_REPOSITORIES", "0".to_owned()),
        ("GATEWAY_POLICY_MAX_WAIVERS", "0".to_owned()),
    ] {
        let result = support::command(env!("CARGO_BIN_EXE_gateway"))
            .env("GATEWAY_LEDGER_URL", "http://ledger.test")
            .env(variable, &value)
            .output()
            .expect("run gateway with invalid configuration");
        let error = String::from_utf8(result.stderr).unwrap();
        assert!(!result.status.success());
        assert_eq!(result.stdout, [] as [u8; 0]);
        assert!(error.contains(variable), "{error}");
        if variable == "GATEWAY_API_KEYS" {
            assert!(!error.contains(&value) && !error.contains(FIRST_KEY));
        }
    }
}

#[test]
fn rejects_invalid_github_oidc_configuration_before_serving() {
    let repositories_var = "GATEWAY_GITHUB_OIDC_REPOSITORIES";
    let audience_var = "GATEWAY_GITHUB_OIDC_AUDIENCE";
    for (repositories, audience, invalid) in [
        (
            "github.com/example/project",
            Some("fixture"),
            repositories_var,
        ),
        ("example/pro*", Some("fixture"), repositories_var),
        ("*/project", Some("fixture"), repositories_var),
        ("example/project,", Some("fixture"), repositories_var),
        ("example/project", None, audience_var),
        ("example/project", Some("  "), audience_var),
        ("example/project", Some("fixture\n"), audience_var),
    ] {
        let mut command = support::command(env!("CARGO_BIN_EXE_gateway"));
        command
            .env("GATEWAY_LEDGER_URL", "http://ledger.test")
            .env(repositories_var, repositories);
        if let Some(audience) = audience {
            command.env(audience_var, audience);
        }

        let result = command
            .output()
            .expect("run gateway with invalid configuration");
        assert!(!result.status.success());
        assert_eq!(result.stdout, [] as [u8; 0]);
        let error = String::from_utf8(result.stderr).unwrap();
        assert!(error.contains(invalid), "{error}");
        assert!(!error.contains(repositories));
    }
}

#[test]
fn github_oidc_can_be_enabled_without_api_keys_and_has_local_readiness() {
    let gateway = start_gateway(1024, 1000, |command| {
        command
            .env("GATEWAY_GITHUB_OIDC_REPOSITORIES", "Example/*")
            .env("GATEWAY_GITHUB_OIDC_AUDIENCE", "fixture");
    });
    let readiness = request(
        gateway.address,
        "GET /readyz HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n",
    );
    expect_status(&readiness, 204);
    expect_status(&submit(&gateway, Some(FIRST_KEY), "", VALID), 401);
}

#[test]
fn keygen_emits_one_random_key_and_a_usable_hash_entry() {
    let ledger = LedgerStub::reply(201, RECEIPT);
    let generate = || {
        let result = support::command(env!("CARGO_BIN_EXE_gateway"))
            .args(["keygen", "build"])
            .output()
            .expect("run keygen");
        assert!(result.status.success());
        assert_eq!(result.stderr, [] as [u8; 0]);
        let output = String::from_utf8(result.stdout).unwrap();
        let mut lines = output.lines();
        let key = lines.next().unwrap().strip_prefix("Key: ").unwrap();
        let config = lines
            .next()
            .unwrap()
            .strip_prefix("GATEWAY_API_KEYS entry: ")
            .unwrap();
        assert!(lines.next().is_none());
        assert_eq!(key.len(), 64);
        assert!(key.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert_eq!(output.matches(key).count(), 1);
        assert_eq!(config, entry("build", key));
        (key.to_owned(), config.to_owned())
    };
    let (key, config) = generate();
    let (other_key, _) = generate();
    assert_ne!(key, other_key);
    let gateway = start_with_ledger(&config, 1, 1024, 1000, ledger.address);
    expect_status(&submit(&gateway, Some(&other_key), "", VALID), 401);
    expect_status(&submit(&gateway, Some(&key), "", VALID), 201);

    for args in [
        vec!["keygen"],
        vec!["keygen", "bad label"],
        vec!["keygen", "build", "extra"],
    ] {
        let invalid = support::command(env!("CARGO_BIN_EXE_gateway"))
            .args(args)
            .output()
            .unwrap();
        assert!(!invalid.status.success());
        assert_eq!(invalid.stdout, [] as [u8; 0]);
    }
}
