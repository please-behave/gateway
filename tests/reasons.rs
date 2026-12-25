//! @verifies REQ-0003, REQ-0004, REQ-0022, REQ-0023, REQ-0030

#[path = "support/failed_start.rs"]
mod failed_start;
#[path = "support/ingest.rs"]
mod fixtures;
#[path = "support/free_port.rs"]
mod free_port;
mod support;

use std::{
    io::Read,
    net::{SocketAddr, TcpStream},
    process::Stdio,
    thread,
    time::Duration,
};

use failed_start::assert_failed_start;
use fixtures::{LedgerStub, STALLED_TIMEOUT_MS, expect_reason, expect_status, header, post};
use free_port::unused_address;
use serde_json::Value;
use sha2::{Digest, Sha256};
use support::http::{Gateway, UNREACHABLE, request, start_gateway};

const KEY: &str = "fixture-reason-key";
const VALID: &str = r#"{"schema_version":1,"repository":"github.com/example/project","commit":"0123456789abcdef0123456789abcdef01234567","execution_points":["pre-push"],"overall":"PASS","results":[{"id":"test","kind":"check","status":"WARN"}]}"#;
const RECEIPT: &str = r#"{"id":"0198b0a7-46a8-7000-8000-000000000001"}"#;
const ATTESTATIONS: &str = "/v1/attestations";

fn start(allowance: usize, body_limit: usize, timeout_ms: usize, ledger: SocketAddr) -> Gateway {
    start_gateway(body_limit, timeout_ms, |command| {
        command
            .env("GATEWAY_LEDGER_URL", format!("http://{ledger}"))
            .env(
                "GATEWAY_API_KEYS",
                format!("build:{}", fixtures::hex(&Sha256::digest(KEY.as_bytes()))),
            )
            .env("GATEWAY_BUFFER_MAX_BYTES", "0")
            .env("GATEWAY_RATE_LIMIT_PER_MINUTE", allowance.to_string());
    })
}

fn submit(gateway: &Gateway, body: &str) -> String {
    post(gateway.address, ATTESTATIONS, Some(KEY), "", body)
}

fn get(gateway: &Gateway, path: &str) -> String {
    request(
        gateway.address,
        &format!("GET {path} HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n"),
    )
}

#[test]
fn rejects_with_the_reason_of_the_case() {
    let ledger = LedgerStub::reply(201, RECEIPT);
    let gateway = start(8, 1024, 1000, ledger.address);

    expect_reason(&submit(&gateway, "{"), 400, "invalid_json");
    expect_reason(&submit(&gateway, "{}"), 400, "invalid_document");
    expect_reason(
        &post(
            gateway.address,
            "/v1/rule-registrations",
            Some(KEY),
            "",
            "{}",
        ),
        403,
        "oidc_required",
    );
    expect_reason(
        &submit(&gateway, &VALID.replace("pre-push", "check")),
        403,
        "execution_point_not_allowed",
    );
    expect_reason(&get(&gateway, "/missing"), 404, "not_found");
    expect_reason(&get(&gateway, ATTESTATIONS), 405, "method_not_allowed");
    expect_reason(&submit(&gateway, &"x".repeat(1025)), 413, "body_too_large");
    let incomplete = request(
        gateway.address,
        &format!(
            "POST {ATTESTATIONS} HTTP/1.1\r\nHost: test\r\nConnection: close\r\nAuthorization: Bearer {KEY}\r\nContent-Length: 3\r\n\r\n{{"
        ),
    );
    expect_reason(&incomplete, 408, "request_timeout");
    assert!(ledger.requests.try_recv().is_err());
}

#[test]
fn limits_by_rate_and_withholds_the_reason_of_an_unauthorized_request() {
    let ledger = LedgerStub::reply(201, RECEIPT);
    let gateway = start(1, 1024, 1000, ledger.address);

    let unauthorized = post(gateway.address, ATTESTATIONS, None, "", VALID);
    expect_status(&unauthorized, 401);
    assert_eq!(header(&unauthorized, "x-reason"), None);
    expect_status(&submit(&gateway, VALID), 201);
    expect_reason(&submit(&gateway, VALID), 429, "rate_limited");
    let logs = gateway.stop();

    let completed = completed_lines(&logs);
    assert_eq!(completed[0]["reason"], "credential_missing");
    assert!(completed[1].get("reason").is_none());
    assert_eq!(completed[2]["reason"], "rate_limited");
}

#[test]
fn logs_why_a_credential_was_refused() {
    let gateway = start(8, 1024, 1000, UNREACHABLE);
    let cases = [
        ("", "credential_missing"),
        ("Authorization: Basic fixture\r\n", "credential_malformed"),
        ("Authorization: Bearer \r\n", "credential_malformed"),
        (
            "Authorization: Bearer a\r\nAuthorization: Bearer b\r\n",
            "credential_malformed",
        ),
        ("Authorization: Bearer fixture\r\n", "api_key_unknown"),
        ("Authorization: Bearer aa.bb.cc\r\n", "oidc_disabled"),
    ];
    for (authorization, _) in cases {
        let refused = post(gateway.address, ATTESTATIONS, None, authorization, VALID);
        expect_status(&refused, 401);
    }

    let completed = completed_lines(&gateway.stop());
    assert_eq!(completed.len(), cases.len());
    for (line, (_, reason)) in completed.iter().zip(cases) {
        assert_eq!(line["reason"], reason);
        assert_eq!(line["level"], "INFO");
    }
}

#[test]
fn warns_once_at_start_when_the_ledger_is_not_ready_and_serves_anyway() {
    let gateway = start(1, 1024, 1000, UNREACHABLE);
    expect_status(&get(&gateway, "/readyz"), 204);
    thread::sleep(Duration::from_millis(500));
    let logs = gateway.stop();
    let warnings: Vec<Value> = logs
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .filter(|line: &Value| line["level"] == "WARN")
        .collect();
    assert_eq!(warnings.len(), 1, "{logs}");
    assert_eq!(warnings[0]["message"], "ledger not ready at start");
    assert_eq!(warnings[0]["reason"], "ledger_unreachable");

    let ledger = LedgerStub::reply(201, RECEIPT);
    let gateway = start(1, 1024, 1000, ledger.address);
    thread::sleep(Duration::from_millis(500));
    assert!(!gateway.stop().contains("WARN"));
}

#[test]
fn reports_ledger_failures_with_a_warning_and_their_reason() {
    let ledger = LedgerStub::reply(200, RECEIPT);
    let gateway = start(1, 1024, 1000, ledger.address);
    expect_reason(&submit(&gateway, VALID), 502, "ledger_unexpected_response");
    assert_completed(
        &gateway.stop(),
        502,
        "WARN",
        Some("ledger_unexpected_response"),
    );

    let gateway = start(1, 1024, 1000, UNREACHABLE);
    expect_reason(&submit(&gateway, VALID), 503, "ledger_unreachable");
    assert_completed(&gateway.stop(), 503, "WARN", Some("ledger_unreachable"));

    let ledger = LedgerStub::reply(500, "");
    let gateway = start(1, 1024, 1000, ledger.address);
    expect_reason(&submit(&gateway, VALID), 503, "ledger_unreachable");

    let ledger = LedgerStub::stalling("");
    let gateway = start(1, 1024, STALLED_TIMEOUT_MS.into(), ledger.address);
    expect_reason(&submit(&gateway, VALID), 504, "ledger_timeout");
    assert!(ledger.received());
    assert_completed(&gateway.stop(), 504, "WARN", Some("ledger_timeout"));
}

#[test]
fn logs_client_rejections_and_successes_at_info() {
    let ledger = LedgerStub::reply(201, RECEIPT);
    let gateway = start(8, 1024, 1000, ledger.address);
    let created = submit(&gateway, VALID);
    expect_status(&created, 201);
    expect_reason(&get(&gateway, "/missing"), 404, "not_found");
    let logs = gateway.stop();

    let completed = completed_lines(&logs);
    assert_eq!(completed.len(), 2, "{logs}");
    for line in &completed {
        assert_eq!(line["level"], "INFO");
        assert!(line["duration_ms"].is_u64(), "{line}");
        assert!(line.get("fields").is_none(), "{line}");
        assert!(line.get("spans").is_none(), "{line}");
    }
    let request_id = header(&created, "x-request-id").unwrap();
    assert_eq!(completed[0]["span"]["request_id"], request_id);
    assert_eq!(completed[0]["route"], ATTESTATIONS);
    assert_eq!(completed[0]["status"], 201);
    assert!(completed[0].get("reason").is_none());
    assert_eq!(completed[1]["reason"], "not_found");
}

#[test]
fn logs_only_failing_health_requests() {
    let gateway = start_gateway(1024, 1000, |_| {});
    for path in ["/healthz", "/readyz"] {
        expect_status(&get(&gateway, path), 204);
    }
    let rejected = request(
        gateway.address,
        "HEAD /readyz HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n",
    );
    expect_status(&rejected, 405);

    assert_completed(&gateway.stop(), 405, "INFO", Some("method_not_allowed"));
}

#[test]
fn logs_no_credential_document_or_ledger_response() {
    let ledger = LedgerStub::reply(200, "ledger-diagnostic");
    let gateway = start(8, 1024, 1000, ledger.address);
    expect_status(&submit(&gateway, VALID), 502);
    let logs = gateway.stop();

    for secret in [KEY, "github.com/example/project", "ledger-diagnostic"] {
        assert!(!logs.contains(secret), "{logs}");
    }
}

#[test]
fn filters_the_log_by_gateway_log() {
    let address = unused_address();
    let ledger = LedgerStub::reply(500, "");
    let mut child = support::command(env!("CARGO_BIN_EXE_gateway"))
        .env("GATEWAY_BIND_ADDR", address.to_string())
        .env("GATEWAY_LEDGER_URL", format!("http://{}", ledger.address))
        .env(
            "GATEWAY_API_KEYS",
            format!("build:{}", fixtures::hex(&Sha256::digest(KEY.as_bytes()))),
        )
        .env("GATEWAY_BUFFER_MAX_BYTES", "0")
        .env("GATEWAY_LOG", "warn")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start gateway");
    let mut served = false;
    for _ in 0..100 {
        if TcpStream::connect(address).is_ok() {
            served = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(served, "gateway did not start");
    expect_status(
        &request(
            address,
            "GET /missing HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n",
        ),
        404,
    );
    let failed = post(address, ATTESTATIONS, Some(KEY), "", VALID);
    expect_reason(&failed, 503, "ledger_unreachable");
    child.kill().expect("stop gateway");
    let mut logs = String::new();
    child
        .stderr
        .take()
        .expect("capture gateway logs")
        .read_to_string(&mut logs)
        .expect("read gateway logs");
    child.wait().expect("wait for gateway");

    assert_completed(&logs, 503, "WARN", Some("ledger_unreachable"));
    assert_eq!(logs.lines().count(), 1, "{logs}");
    assert_eq!(
        completed_lines(&logs)[0]["span"]["request_id"],
        header(&failed, "x-request-id").unwrap()
    );
}

#[test]
fn refuses_to_start_with_an_invalid_log_filter() {
    let output = support::command(env!("CARGO_BIN_EXE_gateway"))
        .env("GATEWAY_LEDGER_URL", "http://ledger.test")
        .env("GATEWAY_LOG", "gateway=loud")
        .stdout(Stdio::null())
        .output()
        .expect("run gateway");

    assert_failed_start(&output, "GATEWAY_LOG");
}

fn completed_lines(logs: &str) -> Vec<Value> {
    logs.lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|line| line["message"] == "request completed")
        .collect()
}

fn assert_completed(logs: &str, status: u64, level: &str, reason: Option<&str>) {
    let completed = completed_lines(logs);
    assert_eq!(completed.len(), 1, "{logs}");
    assert_eq!(completed[0]["status"], status);
    assert_eq!(completed[0]["level"], level, "{logs}");
    assert_eq!(
        completed[0]["reason"],
        reason.map_or(Value::Null, Value::from)
    );
}
