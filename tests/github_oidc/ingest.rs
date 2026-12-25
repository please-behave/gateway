//! @verifies REQ-0002, REQ-0003, REQ-0006, REQ-0010, REQ-0011, REQ-0012, REQ-0013, REQ-0014, REQ-0015, REQ-0016, REQ-0017, REQ-0018, REQ-0021, REQ-0022, REQ-0023, REQ-0026, REQ-0031

use super::{
    ATTESTATIONS, INVALID, REPOSITORY, Server, SigningFixture, claims, ingest_config, key_endpoint,
    verifier,
};
use crate::{Config, IngestConfig, buffer::Buffer, gateway_routes};
use axum::{
    extract::Request,
    middleware::{self, Next},
};
use serde_json::{Value, json};
use std::{
    io::{self, Write},
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tracing::instrument::WithSubscriber;

#[path = "../support/delivery.rs"]
mod delivery;
#[path = "../support/ingest.rs"]
pub(super) mod fixtures;
#[path = "policy.rs"]
mod policy;
#[path = "../support/request.rs"]
mod raw;
use super::unreachable::UNREACHABLE;
use delivery::delivered;
use fixtures::{LedgerStub, STALLED_TIMEOUT_MS, expect_status};
use raw::request;

const VALID: &str = r#"{"schema_version":1,"repository":"github.com/example/project","commit":"0123456789abcdef0123456789abcdef01234567","execution_points":["pre-push"],"overall":"PASS","results":[{"id":"test","kind":"check","status":"WARN"}]}"#;
const RECEIPT: &str = r#"{"id":"0198b0a7-46a8-7000-8000-000000000001"}"#;
const RELEASE_PATH: &str = "/v1/facts/releases";
const DEPLOYMENT_PATH: &str = "/v1/facts/deployments";
const DEPLOYMENT: &str =
    r#"{"target":"Live.eu","repository":"git.example.org/team/project","version":"  Release 1  "}"#;
const TARGETS_PATH: &str = "/v1/target-registrations";
const TARGETS: &str = r#"{"targets":[{"name":"Live.eu","description":" Déploiement "},{"name":"staging_1"},{"name":"Live.eu"}]}"#;
const TARGETS_RECEIPT: &str = r#"{"outcomes":[{"name":"Live.eu","outcome":"created"},{"name":"staging_1","outcome":"unchanged"},{"name":"Live.eu","outcome":"unchanged"}]}"#;
const RELEASE_COMMIT: &str = "0123456789ABCDEF0123456789ABCDEF01234567";
const RELEASE: &str = r#"{"repository":"github.com/example/project","version":"  Release 1  ","commit":"0123456789ABCDEF0123456789ABCDEF01234567"}"#;

#[derive(Clone, Default)]
struct CapturedLogs(Arc<Mutex<Vec<u8>>>);

impl Write for CapturedLogs {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct IngestServer {
    _signing_keys: Server,
    _gateway: Server,
    address: SocketAddr,
    token: String,
    logs: CapturedLogs,
}

async fn start_gateway(
    allowance: usize,
    max_body_bytes: usize,
    timeout_ms: u64,
    ledger_address: SocketAddr,
) -> IngestServer {
    start_gateway_with_config(
        ingest_config(allowance),
        max_body_bytes,
        timeout_ms,
        ledger_address,
    )
    .await
}

async fn start_gateway_with_config(
    ingest: IngestConfig,
    max_body_bytes: usize,
    timeout_ms: u64,
    ledger_address: SocketAddr,
) -> IngestServer {
    let signing = SigningFixture::first();
    let (keys, _) = key_endpoint(&signing).await;
    let oidc = verifier("example/*", format!("{}/jwks", keys.url));
    let config = Config {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        ledger_url: format!("http://{ledger_address}/unused?configuration=ignored"),
        max_body_bytes,
        request_timeout: Duration::from_millis(timeout_ms),
        ingest,
    };
    let logs = CapturedLogs::default();
    let writer = logs.clone();
    let subscriber = tracing::Dispatch::new(
        tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .finish(),
    );
    let router = gateway_routes(&config, &Buffer::new(&config).unwrap(), Some(oidc))
        .unwrap()
        .layer(middleware::from_fn(move |request: Request, next: Next| {
            next.run(request).with_subscriber(subscriber.clone())
        }));
    let gateway = Server::start(router).await;
    IngestServer {
        address: gateway
            .url
            .strip_prefix("http://")
            .unwrap()
            .parse()
            .unwrap(),
        token: signing.token("example/project"),
        logs,
        _gateway: gateway,
        _signing_keys: keys,
    }
}

fn post(
    gateway: &IngestServer,
    path: &str,
    credential: Option<&str>,
    headers: &str,
    body: &str,
) -> String {
    fixtures::post(gateway.address, path, credential, headers, body)
}

fn submit(gateway: &IngestServer, credential: Option<&str>, headers: &str, body: &str) -> String {
    post(gateway, ATTESTATIONS, credential, headers, body)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwards_target_registrations_once_with_the_oidc_owner_and_relays_ordered_outcomes() {
    let ledger = LedgerStub::reply(200, TARGETS_RECEIPT);
    let gateway = start_gateway(1, 1024, 1000, ledger.address).await;
    let response = post(&gateway, TARGETS_PATH, Some(&gateway.token), "", TARGETS);
    expect_status(&response, 200);
    assert_eq!(
        serde_json::from_str::<Value>(response.split_once("\r\n\r\n").unwrap().1).unwrap(),
        serde_json::from_str::<Value>(TARGETS_RECEIPT).unwrap()
    );
    let (headers, body) = ledger
        .requests
        .recv_timeout(Duration::from_secs(1))
        .unwrap();
    assert_eq!(headers[0], "POST /v1/target-registrations HTTP/1.1");
    assert!(
        !headers
            .iter()
            .any(|line| line.starts_with("authorization:"))
    );
    let mut expected = serde_json::from_str::<Value>(TARGETS).unwrap();
    expected["sender"] = json!(REPOSITORY);
    assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), expected);
    expect_status(&submit(&gateway, Some(&gateway.token), "", VALID), 429);
    assert!(ledger.requests.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejects_unauthenticated_invalid_and_oversized_target_registrations_before_delivery() {
    let ledger = LedgerStub::reply(200, TARGETS_RECEIPT);
    let gateway = start_gateway(20, 4096, 1000, ledger.address).await;
    for key in [None, Some(INVALID)] {
        let response = post(&gateway, TARGETS_PATH, key, "", TARGETS);
        expect_status(&response, 401);
        assert!(response.contains("\r\nwww-authenticate: Bearer\r\n"));
    }
    for invalid in [
        "{".to_owned(),
        TARGETS.replacen('{', r#"{"sender":"another-owner","#, 1),
        TARGETS.replace(
            r#""name":"Live.eu""#,
            r#""name":"Live.eu","owner":"another-owner""#,
        ),
        TARGETS.replace(r#""name":"Live.eu""#, r#""name":"Live.eu","name":"spoof""#),
        TARGETS.replace("staging_1", "-staging"),
        TARGETS.replace("staging_1", r"staging\n"),
        TARGETS.replace("staging_1", &"a".repeat(65)),
        TARGETS.replace(" Déploiement ", r"description\u0000"),
        TARGETS.replace(" Déploiement ", ""),
        TARGETS.replace(" Déploiement ", &"ö".repeat(513)),
        json!({"targets": []}).to_string(),
        json!({"targets": vec![json!({"name": "a"}); 101]}).to_string(),
    ] {
        expect_status(
            &post(&gateway, TARGETS_PATH, Some(&gateway.token), "", &invalid),
            400,
        );
    }
    expect_status(
        &post(
            &gateway,
            TARGETS_PATH,
            Some(&gateway.token),
            "",
            &format!("{TARGETS:>4097}"),
        ),
        413,
    );
    assert!(ledger.requests.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reports_target_registration_delivery_failures() {
    let unavailable = start_gateway(1, 1024, 1000, UNREACHABLE).await;
    expect_status(
        &post(
            &unavailable,
            TARGETS_PATH,
            Some(&unavailable.token),
            "",
            TARGETS,
        ),
        503,
    );

    for (status, receipt, expected) in [
        (500, TARGETS_RECEIPT.to_owned(), 503),
        (201, TARGETS_RECEIPT.to_owned(), 502),
        (200, r#"{"outcomes":[]}"#.to_owned(), 502),
        (
            200,
            TARGETS_RECEIPT.replacen("Live.eu", "staging_1", 1),
            502,
        ),
        (200, TARGETS_RECEIPT.replace("created", "conflict"), 502),
    ] {
        let ledger = LedgerStub::reply(status, &receipt);
        let gateway = start_gateway(1, 1024, 1000, ledger.address).await;
        expect_status(
            &post(&gateway, TARGETS_PATH, Some(&gateway.token), "", TARGETS),
            expected,
        );
        ledger
            .requests
            .recv_timeout(Duration::from_secs(1))
            .unwrap();
        assert!(ledger.requests.try_recv().is_err());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwards_deployment_facts_once_and_relays_ledger_outcomes() {
    for (status, receipt) in [
        (201, r#"{"outcome":"created"}"#),
        (200, r#"{"outcome":"unchanged"}"#),
        (400, ""),
    ] {
        let ledger = LedgerStub::reply(status, receipt);
        let gateway = start_gateway(1, 1024, 1000, ledger.address).await;
        let body = if status == 200 {
            json!({
                "target": "Live.eu",
                "repository": "git.example.org/team/project",
                "commit": "ABCDEF01".repeat(8),
            })
            .to_string()
        } else {
            DEPLOYMENT.to_owned()
        };
        let response = post(&gateway, DEPLOYMENT_PATH, Some(&gateway.token), "", &body);
        expect_status(&response, status);
        assert_eq!(response.split_once("\r\n\r\n").unwrap().1, receipt);

        let (headers, forwarded) = ledger.requests.try_recv().unwrap();
        assert_eq!(headers[0], "POST /v1/facts/deployments HTTP/1.1");
        assert!(
            !headers
                .iter()
                .any(|header| header.starts_with("authorization:"))
        );
        let mut expected: Value = serde_json::from_str(&body).unwrap();
        expected["sender"] = REPOSITORY.into();
        expected["auth_method"] = "github_oidc".into();
        assert_eq!(
            serde_json::from_slice::<Value>(&forwarded).unwrap(),
            expected
        );
        expect_status(&submit(&gateway, Some(&gateway.token), "", VALID), 429);
        assert!(ledger.requests.try_recv().is_err());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejects_unauthenticated_invalid_and_oversized_deployments_before_delivery() {
    let ledger = LedgerStub::reply(201, r#"{"outcome":"created"}"#);
    let invalid = [
        "{".to_owned(),
        DEPLOYMENT.replacen('{', &format!(r#"{{"commit":"{RELEASE_COMMIT}","#), 1),
        DEPLOYMENT.replace(r#","version":"  Release 1  ""#, ""),
        DEPLOYMENT.replace(r#""version":"  Release 1  ""#, r#""commit":"01234567""#),
        DEPLOYMENT.replace("Live.eu", r"Live.eu\n"),
        DEPLOYMENT.replace("git.example.org/team/project", ""),
        DEPLOYMENT.replace("  Release 1  ", &"é".repeat(257)),
        DEPLOYMENT.replace("  Release 1  ", r"release\u0000"),
        DEPLOYMENT.replacen('{', r#"{"target":"duplicate","#, 1),
        DEPLOYMENT.replacen('{', r#"{"owner":"forged","#, 1),
        DEPLOYMENT.replacen('{', r#"{"sender":"forged","#, 1),
        DEPLOYMENT.replacen('{', r#"{"auth_method":"github_oidc","#, 1),
    ];
    let gateway = start_gateway(invalid.len() + 1, 4096, 1000, ledger.address).await;
    for credential in [None, Some(INVALID)] {
        let response = post(&gateway, DEPLOYMENT_PATH, credential, "", DEPLOYMENT);
        expect_status(&response, 401);
        assert!(response.contains("\r\nwww-authenticate: Bearer\r\n"));
    }
    for body in invalid {
        expect_status(
            &post(&gateway, DEPLOYMENT_PATH, Some(&gateway.token), "", &body),
            400,
        );
    }
    let oversized = " ".repeat(4097);
    expect_status(
        &post(
            &gateway,
            DEPLOYMENT_PATH,
            Some(&gateway.token),
            "",
            &oversized,
        ),
        413,
    );
    let limited = submit(&gateway, Some(&gateway.token), "", VALID);
    expect_status(&limited, 429);
    assert!(limited.contains("\r\nretry-after: "));
    assert!(ledger.requests.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reports_invalid_deployment_receipts_and_delivery_failures() {
    for (status, receipt, expected) in [
        (500, "failure", 503),
        (400, "unexpected rejection", 502),
        (409, r#"{"outcome":"conflict"}"#, 502),
        (200, r#"{"outcome":"created"}"#, 502),
        (201, r#"{"outcome":"created","outcome":"created"}"#, 502),
    ] {
        let ledger = LedgerStub::reply(status, receipt);
        let gateway = start_gateway(1, 1024, 1000, ledger.address).await;
        expect_status(
            &post(
                &gateway,
                DEPLOYMENT_PATH,
                Some(&gateway.token),
                "",
                DEPLOYMENT,
            ),
            expected,
        );
        assert!(ledger.requests.try_recv().is_ok());
        assert!(ledger.requests.try_recv().is_err());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwards_release_facts_once_and_relays_each_ledger_outcome() {
    for (status, outcome) in [(201, "created"), (200, "unchanged"), (409, "conflict")] {
        let receipt = json!({"outcome": outcome}).to_string();
        let ledger = LedgerStub::reply(status, &receipt);
        let gateway = start_gateway(1, 1024, 1000, ledger.address).await;
        let body = if status == 200 {
            RELEASE.replace(RELEASE_COMMIT, &"a".repeat(64))
        } else {
            RELEASE.to_owned()
        };
        let response = post(&gateway, RELEASE_PATH, Some(&gateway.token), "", &body);
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status} ")),
            "{response}"
        );
        assert!(response.contains("\r\ncontent-type: application/json\r\n"));
        assert_eq!(response.split_once("\r\n\r\n").unwrap().1, receipt);

        let (headers, forwarded) = ledger.requests.try_recv().unwrap();
        assert_eq!(headers[0], "POST /v1/facts/releases HTTP/1.1");
        assert!(
            !headers
                .iter()
                .any(|header| header.starts_with("authorization:"))
        );
        let mut expected: Value = serde_json::from_str(&body).unwrap();
        expected["sender"] = REPOSITORY.into();
        expected["auth_method"] = "github_oidc".into();
        assert_eq!(
            serde_json::from_slice::<Value>(&forwarded).unwrap(),
            expected
        );
        assert!(ledger.requests.try_recv().is_err());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwards_the_optional_context_of_an_oidc_attestation_unchanged() {
    let ledger = LedgerStub::reply(201, RECEIPT);
    let gateway = start_gateway(2, 1024, 1000, ledger.address).await;
    let mut attestation: Value = serde_json::from_str(VALID).unwrap();
    attestation["repository"] = json!(REPOSITORY);
    attestation["execution_points"] = json!(["release"]);
    attestation["context"] = json!("linux/arm64");
    expect_status(
        &submit(&gateway, Some(&gateway.token), "", &attestation.to_string()),
        201,
    );
    let (_, body) = ledger.requests.try_recv().unwrap();
    assert_eq!(
        delivered(&body),
        json!({"sender": REPOSITORY, "auth_method": "github_oidc", "attestation": attestation})
    );
}

fn token_with(extra: &[(&str, Value)]) -> String {
    let fixture = SigningFixture::first();
    let mut claims = claims("example/project");
    for (name, value) in extra {
        claims[*name] = value.clone();
    }
    fixture.sign(&claims, fixture.jwk["kid"].as_str().unwrap())
}

async fn forwarded_envelope(token: &str, body: &str) -> Value {
    let ledger = LedgerStub::reply(201, RECEIPT);
    let gateway = start_gateway(2, 4096, 1000, ledger.address).await;
    expect_status(&submit(&gateway, Some(token), "", body), 201);
    let (_, forwarded) = ledger.requests.try_recv().unwrap();
    delivered(&forwarded)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwards_the_address_of_the_run_attempt_from_the_verified_token() {
    let token = token_with(&[("run_id", json!("1234567890")), ("run_attempt", json!("2"))]);
    let envelope = forwarded_envelope(&token, VALID).await;
    assert_eq!(
        envelope["ci_run_url"],
        "https://github.com/example/project/actions/runs/1234567890/attempts/2"
    );
    assert_eq!(envelope["auth_method"], "github_oidc");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwards_no_address_without_valid_run_claims() {
    let attestation: Value = serde_json::from_str(VALID).unwrap();
    let expected =
        json!({"sender": REPOSITORY, "auth_method": "github_oidc", "attestation": attestation});
    let cases = [
        vec![],
        vec![("run_id", json!("1"))],
        vec![("run_attempt", json!("1"))],
        vec![("run_id", json!("12a")), ("run_attempt", json!("1"))],
        vec![("run_id", json!("1")), ("run_attempt", json!("0"))],
        vec![("run_id", json!("1")), ("run_attempt", json!("1234567"))],
        vec![
            ("run_id", json!("1".repeat(21))),
            ("run_attempt", json!("1")),
        ],
        vec![("run_id", json!("../1")), ("run_attempt", json!("1"))],
        vec![("run_id", json!(1)), ("run_attempt", json!(1))],
        vec![("run_id", json!(null)), ("run_attempt", json!("1"))],
    ];
    for extra in cases {
        assert_eq!(
            forwarded_envelope(&token_with(&extra), VALID).await,
            expected,
            "{extra:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejects_a_client_supplied_address_in_an_oidc_attestation() {
    let token = token_with(&[("run_id", json!("1")), ("run_attempt", json!("1"))]);
    let supplied = VALID.replacen('{', r#"{"ci_run_url":"https://evil.example/run","#, 1);
    let ledger = LedgerStub::reply(201, RECEIPT);
    let gateway = start_gateway(2, 4096, 1000, ledger.address).await;
    let response = submit(&gateway, Some(&token), "", &supplied);
    expect_status(&response, 400);
    assert!(ledger.requests.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commit_links_require_the_normalized_oidc_repository() {
    let ledger = LedgerStub::reply(201, "");
    let gateway = start_gateway(2, 1024, 1000, ledger.address).await;
    let mut link = json!({
        "repository": "github.com/unrelated/project",
        "commit": RELEASE_COMMIT,
        "run_ids": ["550e8400-e29b-41d4-a716-446655440000"],
    });
    let path = "/v1/commit-links";
    expect_status(
        &post(&gateway, path, Some(&gateway.token), "", &link.to_string()),
        403,
    );
    assert!(ledger.requests.try_recv().is_err());

    link["repository"] = json!(REPOSITORY.to_uppercase());
    expect_status(
        &post(&gateway, path, Some(&gateway.token), "", &link.to_string()),
        201,
    );
    let (_, body) = ledger.requests.try_recv().unwrap();
    link["repository"] = json!(REPOSITORY);
    link["sender"] = json!(REPOSITORY);
    assert_eq!(delivered(&body), link);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_records_require_the_normalized_oidc_repository() {
    let ledger = LedgerStub::reply(201, "");
    let gateway = start_gateway(2, 4096, 1000, ledger.address).await;
    let mut record = json!({
        "repository": "github.com/unrelated/project",
        "ref_updates": [{"ref": "refs/heads/main", "old": null, "new": RELEASE_COMMIT}],
        "commits": [{"commit": RELEASE_COMMIT, "run_ids": ["550e8400-e29b-41d4-a716-446655440000"]}],
        "truncated": false,
    });
    let path = "/v1/pushes";
    expect_status(
        &post(
            &gateway,
            path,
            Some(&gateway.token),
            "",
            &record.to_string(),
        ),
        403,
    );
    assert!(ledger.requests.try_recv().is_err());

    record["repository"] = json!(REPOSITORY.to_uppercase());
    expect_status(
        &post(
            &gateway,
            path,
            Some(&gateway.token),
            "",
            &record.to_string(),
        ),
        201,
    );
    let (_, body) = ledger.requests.try_recv().unwrap();
    record["repository"] = json!(REPOSITORY);
    record["sender"] = json!(REPOSITORY);
    assert_eq!(delivered(&body), record);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejects_invalid_release_requests_and_shares_the_ingest_allowance() {
    let ledger = LedgerStub::reply(201, r#"{"outcome":"created"}"#);
    let invalid = [
        "{".to_owned(),
        RELEASE.replace(RELEASE_COMMIT, &"a".repeat(39)),
        RELEASE.replace(RELEASE_COMMIT, &"g".repeat(40)),
        RELEASE.replace(RELEASE_COMMIT, &format!(r"{RELEASE_COMMIT}\n")),
        RELEASE.replace("  Release 1  ", ""),
        RELEASE.replace("  Release 1  ", &"é".repeat(257)),
        RELEASE.replace("  Release 1  ", r"release\u0000"),
        RELEASE.replacen('{', r#"{"sender":"forged","#, 1),
        RELEASE.replacen('{', r#"{"auth_method":"github_oidc","#, 1),
        RELEASE.replacen('{', r#"{"version":"duplicate","#, 1),
        RELEASE.replace(r#""version":"  Release 1  ","#, ""),
    ];
    let gateway = start_gateway(invalid.len() + 1, 1024, 1000, ledger.address).await;
    for credential in [None, Some(INVALID)] {
        let response = post(&gateway, RELEASE_PATH, credential, "", RELEASE);
        expect_status(&response, 401);
        assert!(response.contains("\r\nwww-authenticate: Bearer\r\n"));
    }
    for body in invalid {
        expect_status(
            &post(&gateway, RELEASE_PATH, Some(&gateway.token), "", &body),
            400,
        );
    }
    let oversized = " ".repeat(1025);
    expect_status(
        &post(&gateway, RELEASE_PATH, Some(&gateway.token), "", &oversized),
        413,
    );
    let limited = submit(&gateway, Some(&gateway.token), "", VALID);
    expect_status(&limited, 429);
    assert!(limited.contains("\r\nretry-after: "));
    assert!(ledger.requests.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reports_release_delivery_failures_without_retrying() {
    let offline = start_gateway(1, 1024, 1000, UNREACHABLE).await;
    expect_status(
        &post(&offline, RELEASE_PATH, Some(&offline.token), "", RELEASE),
        503,
    );

    for (ledger_status, receipt, gateway_status) in [
        (500, "failure", 503),
        (400, "unexpected rejection", 502),
        (200, r#"{"outcome":"created"}"#, 502),
        (409, r#"{"outcome":"conflict","outcome":"conflict"}"#, 502),
        (201, r#"{"outcome":"created","extra":"unexpected"}"#, 502),
    ] {
        let ledger = LedgerStub::reply(ledger_status, receipt);
        let gateway = start_gateway(1, 1024, 1000, ledger.address).await;
        expect_status(
            &post(&gateway, RELEASE_PATH, Some(&gateway.token), "", RELEASE),
            gateway_status,
        );
        assert!(ledger.requests.try_recv().is_ok());
        assert!(ledger.requests.try_recv().is_err());
    }
}

const REGISTRATION_PATH: &str = "/v1/rule-registrations";

fn registration() -> Value {
    json!({
        "commit": "0123456789abcdef0123456789abcdef01234567",
        "rules": [{
            "source": "github.com/example/project",
            "path": "rules/verify",
            "id": "verify",
            "version": "1.0.1",
            "kind": "check",
            "definition": {
                "command": "scripts/verify.sh",
                "retries": 3,
                "offset": i64::MIN,
                "limit": i64::MAX,
                "enabled": true,
                "args": ["--strict", 0, {"nested": -1}]
            },
            "files": {
                "verify.sh": format!("sha256:{}", "a".repeat(64)),
                "tests/verify_test.sh": format!("sha256:{}", "b".repeat(64))
            },
            "shared_files": {"scripts/common.sh": format!("sha256:{}", "c".repeat(64))},
            "knowledge": {
                "purpose": "Make the verification repeatable.",
                "problem": "Ad hoc checks miss regressions.",
                "value": "Changes can be checked consistently.",
                "conditions": [{"statement": "Tests pass.", "rationale": "They cover the contract."}],
                "placement": "All repositories use this policy.",
                "extension": {"flag": true, "lines": ["one\r\ntwo"]}
            }
        }]
    })
}

fn outcome(kind: &str, hex: &str) -> Value {
    json!({"outcome": kind, "digest": format!("v2:sha256:{}", hex.repeat(64))})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwards_the_complete_batch_and_returns_the_ordered_ledger_outcomes() {
    let first = json!({"outcomes": [outcome("created", "1"), outcome("conflict", "2")]});
    let repeated = json!({"outcomes": [outcome("unchanged", "1"), outcome("conflict", "2")]});
    let mut replies = [first.to_string(), repeated.to_string()].into_iter();
    let ledger = LedgerStub::serve(200, String::new(), move || replies.next().unwrap());
    let gateway = start_gateway(2, 4096, 1000, ledger.address).await;

    let mut batch = registration();
    let mut review = batch["rules"][0].clone();
    review["kind"] = json!("review");
    review["path"] = json!(".");
    review["id"] = json!("review");
    review["blocking"] = json!(false);
    review["prompt"] = json!("Review the change.");
    batch["rules"].as_array_mut().unwrap().push(review);

    let body = batch.to_string();
    batch["sender"] = json!(REPOSITORY);
    for expected in [first, repeated] {
        let response = post(
            &gateway,
            REGISTRATION_PATH,
            Some(&gateway.token),
            "X-Sender: impersonator\r\n",
            &body,
        );
        expect_status(&response, 200);
        let receipt: Value =
            serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(receipt, expected);

        let (headers, forwarded) = ledger.requests.try_recv().unwrap();
        assert_eq!(headers[0], "POST /v1/rule-registrations HTTP/1.1");
        assert!(
            headers
                .iter()
                .all(|header| !header.contains(&gateway.token))
        );
        let forwarded: Value = serde_json::from_slice(&forwarded).unwrap();
        assert_eq!(forwarded, batch);
    }
    assert!(ledger.requests.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn registrations_use_the_same_authentication_rate_allowance_and_body_limit() {
    let ledger = LedgerStub::reply(201, RECEIPT);
    let body = registration().to_string();
    let oversized = "x".repeat(body.len() + 1);
    let gateway = start_gateway(3, body.len(), 1000, ledger.address).await;
    let register = |key, body| post(&gateway, REGISTRATION_PATH, key, "", body);

    let missing = register(None, &oversized);
    expect_status(&missing, 401);
    assert!(missing.contains("\r\nwww-authenticate: Bearer\r\n"));
    expect_status(&register(Some(INVALID), "{"), 401);
    expect_status(&register(Some(&gateway.token), &oversized), 413);
    expect_status(&register(Some(&gateway.token), "{"), 400);
    expect_status(&submit(&gateway, Some(&gateway.token), "", VALID), 201);
    let limited = register(Some(&gateway.token), &body);
    expect_status(&limited, 429);
    assert!(limited.contains("\r\nretry-after: "));
    assert!(ledger.requests.try_recv().is_ok());
    assert!(ledger.requests.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejects_the_entire_registration_batch_on_an_invalid_rule_or_envelope() {
    let ledger = LedgerStub::reply(500, "");
    let gateway = start_gateway(40, 256 * 1024, 1000, ledger.address).await;
    let valid = registration();
    let mut sender = valid.clone();
    sender["sender"] = json!("impersonator");
    let mut bad_commit = valid.clone();
    bad_commit["commit"] = json!("abcdef");
    let mut empty = valid.clone();
    empty["rules"] = json!([]);
    let mut too_many = valid.clone();
    too_many["rules"] = json!(vec![valid["rules"][0].clone(); 101]);
    let mut missing_knowledge = valid.clone();
    missing_knowledge["rules"][0]
        .as_object_mut()
        .unwrap()
        .remove("knowledge");
    let mut v1_shape = valid.clone();
    for field in ["definition", "files", "shared_files"] {
        v1_shape["rules"][0].as_object_mut().unwrap().remove(field);
    }
    let mut missing_definition = valid.clone();
    missing_definition["rules"][0]
        .as_object_mut()
        .unwrap()
        .remove("definition");
    let mut missing_files = valid.clone();
    missing_files["rules"][0]
        .as_object_mut()
        .unwrap()
        .remove("files");
    let mut missing_placement = valid.clone();
    missing_placement["rules"][0]["knowledge"]
        .as_object_mut()
        .unwrap()
        .remove("placement");

    let mut invalid = [
        sender,
        bad_commit,
        empty,
        too_many,
        missing_knowledge,
        v1_shape,
        missing_definition,
        missing_files,
        missing_placement,
    ]
    .map(|value| value.to_string())
    .to_vec();
    invalid.extend([
        valid.to_string().replace(
            r#""version":"1.0.1""#,
            r#""version":"1.0.1","version":"1.0.1""#,
        ),
        valid
            .to_string()
            .replace(r#""flag":true"#, r#""line\r\n":true,"line\n":false"#),
    ]);
    for (field, value) in [
        ("sender", json!("impersonator")),
        ("source", json!("https://github.com/example/rules")),
        ("source", json!("github.com:443/example/rules")),
        ("path", json!("rules/../verify")),
        ("id", json!("bad/id")),
        ("version", json!("01.0")),
        ("version", json!("1.0\n")),
        ("version", json!("1.0.")),
        ("version", json!("1.0.01")),
        ("version", json!("1.0.0.0")),
        ("version", json!("1")),
        ("version", json!(format!("{}.0.0", "1".repeat(62)))),
        ("kind", json!("other")),
        ("kind", json!("review")),
        ("blocking", json!(false)),
        ("prompt", json!("check prompt")),
        ("name", json!("é".repeat(81))),
        ("description", json!("x".repeat(65537))),
        ("knowledge", json!({"purpose": "incomplete"})),
    ] {
        let mut batch = valid.clone();
        let mut bad_rule = batch["rules"][0].clone();
        bad_rule[field] = value;
        batch["rules"].as_array_mut().unwrap().push(bad_rule);
        invalid.push(batch.to_string());
    }
    let mut long_knowledge = valid.clone();
    long_knowledge["rules"][0]["knowledge"]["extension"] = json!("x".repeat(65537));
    invalid.push(long_knowledge.to_string());

    for body in invalid {
        expect_status(
            &post(&gateway, REGISTRATION_PATH, Some(&gateway.token), "", &body),
            400,
        );
    }
    assert!(ledger.requests.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejects_the_earlier_registration_shape_as_an_invalid_document() {
    let ledger = LedgerStub::reply(500, "");
    let gateway = start_gateway(4, 256 * 1024, 1000, ledger.address).await;
    let mut rule = registration();
    for field in ["definition", "files", "shared_files"] {
        rule["rules"][0].as_object_mut().unwrap().remove(field);
    }
    let mut set = rule_set_registration();
    set["sets"][0].as_object_mut().unwrap().remove("definition");
    let mut earlier_digest = rule_set_registration();
    earlier_digest["sets"][0]["members"][0]["digest"] =
        json!(format!("v1:sha256:{}", "a".repeat(64)));

    for (path, body) in [
        (REGISTRATION_PATH, rule),
        (RULE_SET_PATH, set),
        (RULE_SET_PATH, earlier_digest),
    ] {
        let response = post(&gateway, path, Some(&gateway.token), "", &body.to_string());
        fixtures::expect_reason(&response, 400, "invalid_document");
    }
    assert!(ledger.requests.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enforces_the_ledger_bounds_of_definitions_and_file_manifests() {
    let ledger = LedgerStub::reply(500, "");
    let gateway = start_gateway(60, 2 * 1024 * 1024, 1000, ledger.address).await;
    let hash = format!("sha256:{}", "a".repeat(64));
    let many = |count: usize| -> Value {
        (0..count)
            .map(|index| (format!("f{index}"), json!(1)))
            .collect::<serde_json::Map<_, _>>()
            .into()
    };
    let files = |count: usize| -> Value {
        (0..count)
            .map(|index| (format!("f{index}"), json!(hash)))
            .collect::<serde_json::Map<_, _>>()
            .into()
    };
    let deep = (0..3).fold(json!("leaf"), |inner, _| json!({"k": [inner]}));
    let valid = [
        ("/definition", many(256)),
        ("/definition", json!({"k".repeat(256): "x".repeat(65536)})),
        ("/definition", json!({"list": vec![0; 1024]})),
        ("/definition", json!({"max": i64::MAX, "min": i64::MIN})),
        ("/definition", deep),
        ("/files", files(4096)),
        ("/files", json!({"a".repeat(256): hash})),
        ("/files", json!({"dir/.hidden/file.txt": hash, "...": hash})),
        ("/shared_files", files(4096)),
    ];
    let invalid = [
        ("/definition", many(257)),
        ("/definition", json!({"k".repeat(257): true})),
        ("/definition", json!({"text": "x".repeat(65537)})),
        ("/definition", json!({"list": vec![0; 1025]})),
        ("/definition", json!({"nested": {"list": vec![0; 1025]}})),
        ("/definition", json!({"big": u64::MAX})),
        ("/definition", json!({"null": null})),
        ("/definition", json!(["list"])),
        ("/files", files(4097)),
        ("/shared_files", files(4097)),
        ("/files", json!({"a".repeat(257): hash})),
        ("/files", json!({"": hash})),
        ("/files", json!({"/absolute": hash})),
        ("/files", json!({"trailing/": hash})),
        ("/files", json!({"a//b": hash})),
        ("/files", json!({"a/../b": hash})),
        ("/files", json!({"./a": hash})),
        ("/files", json!({"a/.": hash})),
        ("/files", json!({"back\\slash": hash})),
        ("/files", json!({"a\u{0}b": hash})),
        (
            "/files",
            json!({"a": "sha256:".to_owned() + &"A".repeat(64)}),
        ),
        (
            "/files",
            json!({"a": "sha256:".to_owned() + &"a".repeat(63)}),
        ),
        (
            "/files",
            json!({"a": "sha256:".to_owned() + &"a".repeat(65)}),
        ),
        (
            "/files",
            json!({"a": "v1:sha256:".to_owned() + &"a".repeat(64)}),
        ),
        ("/files", json!({"a": "a".repeat(64)})),
        ("/files", json!({"a": 1})),
        ("/files", json!(["a"])),
        ("/shared_files", json!({"a": "sha1:abc"})),
    ];
    for (pointer, value) in &valid {
        let mut batch = registration();
        batch["rules"][0][&pointer[1..]] = value.clone();
        let body = batch.to_string();
        let response = post(&gateway, REGISTRATION_PATH, Some(&gateway.token), "", &body);
        assert!(
            response.starts_with("HTTP/1.1 503 "),
            "{pointer} was refused: {}",
            &response[..response.len().min(200)]
        );
    }
    assert_eq!(
        std::iter::from_fn(|| ledger.requests.try_recv().ok()).count(),
        valid.len()
    );
    for (pointer, value) in &invalid {
        let mut batch = registration();
        batch["rules"][0][&pointer[1..]] = value.clone();
        let body = batch.to_string();
        let response = post(&gateway, REGISTRATION_PATH, Some(&gateway.token), "", &body);
        expect_status(&response, 400);
    }
    for (path, value) in [
        ("definition", json!({"version": 1})),
        ("definition", many(257)),
        ("definition", json!({"list": vec![0; 1025]})),
        ("definition", json!({"big": u64::MAX})),
        ("definition", json!([])),
    ] {
        let mut batch = rule_set_registration();
        batch["sets"][0][path] = value;
        expect_status(
            &post(
                &gateway,
                RULE_SET_PATH,
                Some(&gateway.token),
                "",
                &batch.to_string(),
            ),
            400,
        );
    }
    let mut accepted = rule_set_registration();
    accepted["sets"][0]["definition"] = json!({"count": -1, "max": i64::MAX});
    expect_status(
        &post(
            &gateway,
            RULE_SET_PATH,
            Some(&gateway.token),
            "",
            &accepted.to_string(),
        ),
        503,
    );
    for body in [
        registration()
            .to_string()
            .replace(r#""retries":3"#, r#""retries":3.5"#),
        registration()
            .to_string()
            .replace(r#""retries":3"#, r#""retries":3,"retries":4"#),
        registration()
            .to_string()
            .replace(r#""retries":3"#, r#""retries":1e2"#),
    ] {
        expect_status(
            &post(&gateway, REGISTRATION_PATH, Some(&gateway.token), "", &body),
            400,
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn maps_registration_ledger_failures_and_rejects_invalid_receipts() {
    let body = registration().to_string();
    let valid_outcomes = json!({"outcomes": [outcome("created", "a")]}).to_string();
    let earlier_digest = json!({"outcomes": [{
        "outcome": "created", "digest": format!("v1:sha256:{}", "a".repeat(64))
    }]})
    .to_string();
    for (status, receipt, expected) in [
        (500, "upstream diagnostic".into(), 503),
        (400, "upstream diagnostic".into(), 502),
        (201, valid_outcomes.clone(), 502),
        (200, "upstream diagnostic".into(), 502),
        (200, r#"{"outcomes":[]}"#.into(), 502),
        (
            200,
            json!({"outcomes": [outcome("unexpected", "a")]}).to_string(),
            502,
        ),
        (
            200,
            json!({"outcomes": [outcome("created", "A")]}).to_string(),
            502,
        ),
        (200, earlier_digest.clone(), 502),
        (200, json!({"outcomes": [{"outcome": "created", "digest": "v3:sha256:".to_owned() + &"a".repeat(64)}]}).to_string(), 502),
        (200, format!("{valid_outcomes:>17000}"), 502),
    ] {
        let ledger = LedgerStub::reply(status, &receipt);
        let gateway = start_gateway(1, 4096, 1000, ledger.address).await;
        expect_status(
            &post(&gateway, REGISTRATION_PATH, Some(&gateway.token), "", &body),
            expected,
        );
        let logs = gateway.logs.0.lock().unwrap();
        let logs = std::str::from_utf8(&logs).unwrap();
        assert!(logs.contains("request completed"));
        assert!(!logs.contains("upstream diagnostic"));
        assert!(!logs.contains(REPOSITORY));
        assert!(ledger.requests.try_recv().is_ok());
        assert!(ledger.requests.try_recv().is_err());
    }

    let gateway = start_gateway(1, 4096, 1000, UNREACHABLE).await;
    expect_status(
        &post(&gateway, REGISTRATION_PATH, Some(&gateway.token), "", &body),
        503,
    );

    let ledger = LedgerStub::stalling("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n");
    let gateway = start_gateway(1, 4096, STALLED_TIMEOUT_MS.into(), ledger.address).await;
    expect_status(
        &post(&gateway, REGISTRATION_PATH, Some(&gateway.token), "", &body),
        504,
    );
    assert!(ledger.received());
}

const RULE_SET_PATH: &str = "/v1/rule-set-registrations";

fn rule_set_registration() -> Value {
    json!({
        "commit": "0123456789abcdef0123456789abcdef01234567",
        "sets": [{
            "source": "github.com/example/project",
            "path": ".",
            "id": "baseline",
            "version": "1.0",
            "name": "Baseline",
            "description": "Read this as data.\r\n<example>",
            "definition": {"execution_points": ["check"], "limit": -2},
            "knowledge": {
                "purpose": "Explain the baseline.\r\nSecond line.",
                "audience": "Shared repositories",
                "commonality": "Repository conventions",
                "rules": [{"rule": "verify", "role": "Check verification."}],
                "admission": ["Checks repository conventions."],
                "execution_points": "Run during check."
            },
            "members": [{
                "source": "github.com/example/project",
                "path": "rules/verify",
                "id": "verify",
                "version": "2.1.3",
                "digest": outcome("created", "a")["digest"],
                "enabled": false
            }]
        }]
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwards_rule_sets_and_returns_all_ledger_outcomes_in_order() {
    let mut batch = rule_set_registration();
    let sets = batch["sets"].as_array_mut().unwrap();
    let mut rejected = sets[0].clone();
    rejected["members"].as_array_mut().unwrap().push(json!({
        "source": "git.example.com/team/rules",
        "path": ".",
        "id": "other",
        "version": "0.1",
        "digest": outcome("created", "b")["digest"],
        "enabled": true
    }));
    sets[0]["members"][0]["execution_points"] = json!(["check", "a".repeat(128)]);
    sets[0]["members"][0]["file_change_triggers"] = json!(true);
    for id in ["unchanged", "conflict", "invalid_members"] {
        let mut set = if id == "invalid_members" {
            rejected.clone()
        } else {
            sets[0].clone()
        };
        set["id"] = json!(id);
        set.as_object_mut().unwrap().remove("knowledge");
        sets.push(set);
    }
    let expected = json!({"outcomes": [
        outcome("created", "1"),
        outcome("unchanged", "2"),
        outcome("conflict", "3"),
        {"outcome": "invalid_members", "failures": [
            {"member_index": 0, "reason": "unregistered"},
            {"member_index": 1, "reason": "digest_mismatch"}
        ]}
    ]});
    let ledger = LedgerStub::reply(200, &expected.to_string());
    let gateway = start_gateway(1, 8192, 1000, ledger.address).await;
    let response = post(
        &gateway,
        RULE_SET_PATH,
        Some(&gateway.token),
        "X-Sender: impersonator\r\n",
        &batch.to_string(),
    );
    expect_status(&response, 200);
    let receipt: Value = serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(receipt, expected);

    let (headers, body) = ledger.requests.try_recv().unwrap();
    assert_eq!(headers[0], "POST /v1/rule-set-registrations HTTP/1.1");
    assert!(
        headers
            .iter()
            .all(|header| !header.contains(&gateway.token))
    );
    let forwarded: Value = serde_json::from_slice(&body).unwrap();
    batch["sender"] = json!(REPOSITORY);
    assert_eq!(forwarded, batch);
    assert!(ledger.requests.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejects_invalid_rule_set_batches_without_forwarding() {
    let ledger = LedgerStub::reply(500, "");
    let gateway = start_gateway(30, 128 * 1024, 1000, ledger.address).await;
    let valid = rule_set_registration();
    let mut invalid = vec![
        "{".to_string(),
        valid
            .to_string()
            .replace(r#""enabled":false"#, r#""enabled":true,"enabled":false"#),
    ];
    for (pointer, value) in [
        ("/commit", json!("abcd")),
        ("/sets", json!([])),
        ("/sets", json!(vec![valid["sets"][0].clone(); 101])),
        ("/sets/0/name", json!("é".repeat(81))),
        ("/sets/0/description", json!("a".repeat(65537))),
        ("/sets/0/knowledge", json!({"purpose": "incomplete"})),
        (
            "/sets/0/knowledge/rules/0",
            json!({"rule": "verify", "role": "Checks.", "unknown": true}),
        ),
        (
            "/sets/0/members",
            json!(vec![valid["sets"][0]["members"][0].clone(); 257]),
        ),
        (
            "/sets/0/members/0/source",
            json!("github.com:443/example/rules"),
        ),
        ("/sets/0/members/0/path", json!("rules/../verify")),
        ("/sets/0/members/0/version", json!("02.1")),
        (
            "/sets/0/members/0/digest",
            outcome("created", "A")["digest"].clone(),
        ),
        ("/sets/0/members/0/enabled", json!("false")),
        ("/sets/0/members/0/execution_points", json!([])),
        (
            "/sets/0/members/0/execution_points",
            json!(["check", "check"]),
        ),
        (
            "/sets/0/members/0/execution_points",
            json!((0..65).map(|i| i.to_string()).collect::<Vec<_>>()),
        ),
        ("/sets/0/members/0/execution_points", json!([""])),
        (
            "/sets/0/members/0/execution_points",
            json!(["a".repeat(129)]),
        ),
        ("/sets/0/members/0/execution_points", json!(["a\u{0}b"])),
        ("/sets/0/members/0/execution_points", json!("check")),
        ("/sets/0/members/0/file_change_triggers", json!("true")),
    ] {
        let mut batch = valid.clone();
        if let Some(target) = batch.pointer_mut(pointer) {
            *target = value;
        } else {
            let (parent, key) = pointer.rsplit_once('/').unwrap();
            batch.pointer_mut(parent).unwrap()[key] = value;
        }
        invalid.push(batch.to_string());
    }
    for pointer in ["", "/sets/0", "/sets/0/members/0"] {
        let mut batch = valid.clone();
        batch.pointer_mut(pointer).unwrap()["sender"] = json!("impersonator");
        invalid.push(batch.to_string());
    }
    for body in invalid {
        expect_status(
            &post(&gateway, RULE_SET_PATH, Some(&gateway.token), "", &body),
            400,
        );
    }

    for (auth, expected) in [
        (String::new(), 401),
        (format!("Authorization: Bearer {}\r\n", gateway.token), 413),
    ] {
        let response = request(
            gateway.address,
            &format!(
                "POST {RULE_SET_PATH} HTTP/1.1\r\nHost: test\r\nConnection: close\r\n{auth}Content-Length: 131073\r\n\r\n"
            ),
        );
        expect_status(&response, expected);
    }
    assert!(ledger.requests.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejects_invalid_rule_set_ledger_receipts() {
    let mut batch = rule_set_registration();
    let mut second = batch["sets"][0]["members"][0].clone();
    second["id"] = json!("second");
    batch["sets"][0]["members"]
        .as_array_mut()
        .unwrap()
        .push(second);
    let body = batch.to_string();
    let failure =
        |failures| json!({"outcomes": [{"outcome": "invalid_members", "failures": failures}]});
    let member = json!({"member_index": 0, "reason": "unregistered"});
    for receipt in [
        json!({"outcomes": []}),
        failure(json!([])),
        failure(json!([{"member_index": 2, "reason": "unregistered"}])),
        failure(json!([{"member_index": 0, "reason": "unknown"}])),
        failure(json!([member, member])),
        json!({"outcomes": [{"outcome": "created", "digest": "invalid"}]}),
        json!({"outcomes": [{
            "outcome": "created", "digest": format!("v1:sha256:{}", "a".repeat(64))
        }]}),
    ] {
        let ledger = LedgerStub::reply(200, &receipt.to_string());
        let gateway = start_gateway(1, 8192, 1000, ledger.address).await;
        expect_status(
            &post(&gateway, RULE_SET_PATH, Some(&gateway.token), "", &body),
            502,
        );
        assert!(ledger.requests.try_recv().is_ok());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reports_the_reasons_of_oidc_rejections_and_relayed_ledger_verdicts() {
    let ledger = LedgerStub::reply(201, RECEIPT);
    let gateway = start_gateway(8, 4096, 1000, ledger.address).await;
    let token = Some(gateway.token.as_str());
    let other = VALID.replace("example/project", "example/other");
    fixtures::expect_reason(
        &submit(&gateway, token, "", &other),
        403,
        "repository_mismatch",
    );
    let mut batch = registration();
    batch["rules"][0]["source"] = json!("github.com/example/other");
    fixtures::expect_reason(
        &post(&gateway, REGISTRATION_PATH, token, "", &batch.to_string()),
        403,
        "source_mismatch",
    );
    fixtures::expect_reason(
        &post(
            &gateway,
            RELEASE_PATH,
            token,
            "",
            &RELEASE.replace("project", "other"),
        ),
        403,
        "repository_mismatch",
    );
    fixtures::expect_reason(
        &post(&gateway, RELEASE_PATH, token, "", "{"),
        400,
        "invalid_json",
    );
    fixtures::expect_reason(
        &post(&gateway, RELEASE_PATH, token, "", "{}"),
        400,
        "invalid_document",
    );
    assert!(ledger.requests.try_recv().is_err());

    let ledger = LedgerStub::reply(400, "");
    let gateway = start_gateway(1, 4096, 1000, ledger.address).await;
    fixtures::expect_reason(
        &post(
            &gateway,
            DEPLOYMENT_PATH,
            Some(&gateway.token),
            "",
            DEPLOYMENT,
        ),
        400,
        "target_unregistered",
    );

    let ledger = LedgerStub::reply(409, r#"{"outcome":"conflict"}"#);
    let gateway = start_gateway(1, 4096, 1000, ledger.address).await;
    let conflict = post(&gateway, RELEASE_PATH, Some(&gateway.token), "", RELEASE);
    assert!(conflict.starts_with("HTTP/1.1 409 "), "{conflict}");
    assert_eq!(
        fixtures::header(&conflict, "x-reason"),
        Some("release_conflict")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keeps_only_reports_while_the_ledger_is_unreachable() {
    let gateway = start_gateway(5, 4096, 1000, UNREACHABLE).await;
    let token = Some(gateway.token.as_str());
    expect_status(&submit(&gateway, token, "", VALID), 202);
    for (path, body) in [
        (RELEASE_PATH, RELEASE.to_owned()),
        (DEPLOYMENT_PATH, DEPLOYMENT.to_owned()),
        (TARGETS_PATH, TARGETS.to_owned()),
        (REGISTRATION_PATH, registration().to_string()),
    ] {
        fixtures::expect_reason(
            &post(&gateway, path, token, "", &body),
            503,
            "ledger_unreachable",
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sends_the_request_id_of_the_gateway_to_the_ledger_for_every_exchange() {
    let link = json!({
        "repository": REPOSITORY,
        "commit": RELEASE_COMMIT,
        "run_ids": ["550e8400-e29b-41d4-a716-446655440000"],
    })
    .to_string();
    let registered = json!({"outcomes": [outcome("created", "a")]}).to_string();
    let created = r#"{"outcome":"created"}"#;
    for (path, body, status, receipt) in [
        (
            "/v1/attestations",
            VALID.to_owned(),
            201,
            RECEIPT.to_owned(),
        ),
        ("/v1/commit-links", link, 201, String::new()),
        (RELEASE_PATH, RELEASE.to_owned(), 201, created.to_owned()),
        (
            DEPLOYMENT_PATH,
            DEPLOYMENT.to_owned(),
            201,
            created.to_owned(),
        ),
        (
            REGISTRATION_PATH,
            registration().to_string(),
            200,
            registered,
        ),
        (
            TARGETS_PATH,
            TARGETS.to_owned(),
            200,
            TARGETS_RECEIPT.to_owned(),
        ),
    ] {
        let ledger = LedgerStub::reply(status, &receipt);
        let gateway = start_gateway(1, 4096, 1000, ledger.address).await;
        let response = post(
            &gateway,
            path,
            Some(&gateway.token),
            "X-Request-Id: client-id\r\n",
            &body,
        );
        expect_status(&response, status);
        let request_id = fixtures::header(&response, "x-request-id").unwrap();
        assert_ne!(request_id, "client-id");
        let (headers, _) = ledger.requests.try_recv().unwrap();
        let sent: Vec<_> = headers
            .iter()
            .filter(|header| header.starts_with("x-request-id: "))
            .collect();
        assert_eq!(sent, [&format!("x-request-id: {request_id}")], "{path}");
    }
}
