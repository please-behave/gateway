//! @verifies REQ-0031, REQ-0032, REQ-0033, REQ-0035

#[path = "support/failed_start.rs"]
mod failed_start;
mod support;

use std::{
    fs,
    net::SocketAddr,
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{Router, body::Bytes, extract::State, http::StatusCode, http::Uri, routing::post};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use support::http::{Gateway, UNREACHABLE, request, start_gateway};
use tokio::{net::TcpSocket, task::JoinHandle, time::sleep};
use tracing_subscriber::fmt::{
    format::Writer,
    time::{FormatTime, SystemTime},
};

const KEY: &str = "fixture-buffer-key";
const ATTESTATIONS: &str = "/v1/attestations";
const COMMIT_LINKS: &str = "/v1/commit-links";
const PUSHES: &str = "/v1/pushes";
const RUN_ID: &str = "550e8400-e29b-41d4-a716-446655440000";

fn start(ledger: SocketAddr, configure: impl FnOnce(&mut Command)) -> Gateway {
    let hash = Sha256::digest(KEY.as_bytes())
        .iter()
        .fold(String::new(), |hash, byte| format!("{hash}{byte:02x}"));
    start_gateway(65_536, 1000, |command| {
        command
            .env("GATEWAY_LEDGER_URL", format!("http://{ledger}"))
            .env("GATEWAY_API_KEYS", format!("build:{hash}"));
        configure(command);
    })
}

fn submit(gateway: &Gateway, path: &str, body: &Value) -> String {
    let body = body.to_string();
    request(
        gateway.address,
        &format!(
            "POST {path} HTTP/1.1\r\nHost: test\r\nConnection: close\r\nAuthorization: Bearer {KEY}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ),
    )
}

/// Submits a commit link that must be kept and returns its request ID.
fn keep(gateway: &Gateway, commit: char) -> String {
    let response = submit(gateway, COMMIT_LINKS, &link(commit));
    assert_kept(&response);
    request_id(&response)
}

fn assert_kept(response: &str) {
    assert!(response.starts_with("HTTP/1.1 202 "), "{response}");
    assert!(response.ends_with("\r\n\r\n"), "{response}");
    assert!(!response.contains("x-reason"), "{response}");
}

fn request_id(response: &str) -> String {
    response
        .lines()
        .find_map(|line| line.strip_prefix("x-request-id: "))
        .expect("request ID")
        .to_owned()
}

fn attestation() -> Value {
    json!({
        "schema_version": 1,
        "repository": "github.com/example/project",
        "execution_points": ["pre-push"],
        "overall": "PASS",
        "results": [],
    })
}

fn link(commit: char) -> Value {
    json!({
        "repository": "github.com/example/project",
        "commit": commit.to_string().repeat(40),
        "run_ids": [RUN_ID],
    })
}

fn push() -> Value {
    json!({
        "repository": "github.com/example/project",
        "ref_updates": [{"ref": "refs/heads/main", "old": null, "new": "a".repeat(40)}],
        "commits": [{"commit": "a".repeat(40), "run_ids": []}],
        "truncated": false,
    })
}

fn now() -> String {
    let mut now = String::new();
    SystemTime
        .format_time(&mut Writer::new(&mut now))
        .expect("format the time");
    now
}

fn lines(logs: &str, message: &str) -> Vec<Value> {
    logs.lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("JSON log line"))
        .filter(|line| line["message"] == message)
        .collect()
}

fn assert_lost(logs: &str, request_ids: &[String], reason: &str) {
    let lost = lines(logs, "delivery lost");
    assert_eq!(lost.len(), request_ids.len(), "{logs}");
    for (line, request_id) in lost.iter().zip(request_ids) {
        assert_eq!(line["level"], "WARN", "{line}");
        assert_eq!(line["reason"], reason, "{line}");
        assert_eq!(line["span"]["request_id"], *request_id, "{line}");
    }
}

fn terminate(gateway: &mut Gateway) {
    let signal = support::command("kill")
        .args(["-TERM", &gateway.child.id().to_string()])
        .status()
        .expect("send SIGTERM");
    assert!(signal.success());
    let status = gateway.child.wait().expect("wait for gateway");
    assert!(status.success(), "{status}");
}

#[derive(Clone, Copy)]
enum Fault {
    Status(StatusCode),
    LostAnswer,
}

type Faults = fn(&Value, usize) -> Option<Fault>;

#[derive(Clone, Default)]
struct Records {
    attempts: Arc<Mutex<Vec<Value>>>,
    stored: Arc<Mutex<Vec<(String, Value)>>>,
}

/// Takes no connection until the ledger starts on it, and no other test can get the port. Whether an
/// attempt is refused or runs into its timeout depends on the operating system.
fn reserved_port() -> (TcpSocket, SocketAddr) {
    let port = TcpSocket::new_v4().expect("create a socket");
    port.bind("127.0.0.1:0".parse().unwrap())
        .expect("reserve a port");
    let address = port.local_addr().expect("read the reserved address");
    (port, address)
}

/// Stores each delivery once, like the ledger, unless a fault applies to the attempt.
struct Ledger {
    records: Records,
    server: JoinHandle<()>,
}

impl Ledger {
    fn start(port: TcpSocket, faults: Faults) -> Self {
        let records = Records::default();
        let router = Router::new()
            .route("/{*path}", post(take))
            .with_state((records.clone(), faults));
        let listener = port.listen(64).expect("listen as the ledger");
        let server = tokio::spawn(async move {
            axum::serve(listener, router).await.expect("serve");
        });
        Self { records, server }
    }

    async fn stored(&self, count: usize) -> Vec<(String, Value)> {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let stored = self.records.stored.lock().unwrap().clone();
            if stored.len() >= count {
                assert_eq!(stored.len(), count, "{stored:?}");
                return stored;
            }
            assert!(Instant::now() < deadline, "{count} expected: {stored:?}");
            sleep(Duration::from_millis(20)).await;
        }
    }

    async fn stored_commits(&self, count: usize) -> Vec<char> {
        self.stored(count)
            .await
            .iter()
            .map(|(_, body)| commit(body))
            .collect()
    }
}

impl Drop for Ledger {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn commit(link: &Value) -> char {
    link["commit"].as_str().unwrap().chars().next().unwrap()
}

async fn take(
    State((records, faults)): State<(Records, Faults)>,
    uri: Uri,
    body: Bytes,
) -> (StatusCode, String) {
    let body: Value = serde_json::from_slice(&body).expect("JSON delivery");
    let attempt = {
        let mut attempts = records.attempts.lock().unwrap();
        attempts.push(body.clone());
        attempts.len()
    };
    let fault = faults(&body, attempt);
    if let Some(Fault::Status(status)) = fault {
        return (status, String::new());
    }
    let repeated = {
        let mut stored = records.stored.lock().unwrap();
        let repeated = stored
            .iter()
            .any(|(_, earlier)| earlier["delivery_id"] == body["delivery_id"]);
        if !repeated {
            stored.push((uri.path().to_owned(), body));
        }
        repeated
    };
    if let Some(Fault::LostAnswer) = fault {
        return std::future::pending().await;
    }
    let status = if repeated {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    };
    let receipt = if uri.path() == ATTESTATIONS {
        r#"{"id":"0198b0a7-46a8-7000-8000-000000000001"}"#
    } else {
        ""
    };
    (status, receipt.to_owned())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn passes_on_every_kind_in_order_once_the_ledger_is_back() {
    let (port, address) = reserved_port();
    let gateway = start(address, |_| {});
    let mut request_ids = Vec::new();
    for (path, body) in [
        (ATTESTATIONS, attestation()),
        (COMMIT_LINKS, link('a')),
        (PUSHES, push()),
        (COMMIT_LINKS, link('b')),
    ] {
        let response = submit(&gateway, path, &body);
        assert_kept(&response);
        request_ids.push(request_id(&response));
    }
    let back_at = now();
    let ledger = Ledger::start(port, |_, _| None);
    let stored = ledger.stored(4).await;

    let paths: Vec<_> = stored.iter().map(|(path, _)| path.as_str()).collect();
    assert_eq!(paths, [ATTESTATIONS, COMMIT_LINKS, PUSHES, COMMIT_LINKS]);
    let mut earlier = "";
    for ((_, body), request_id) in stored.iter().zip(&request_ids) {
        assert_eq!(body["delivery_id"], *request_id);
        let received_at = body["received_at"].as_str().unwrap();
        assert!(received_at.ends_with('Z'), "{received_at}");
        assert!(earlier < received_at && received_at < back_at.as_str());
        earlier = received_at;
    }
    sleep(Duration::from_millis(200)).await;
    let confirmed = submit(&gateway, ATTESTATIONS, &attestation());
    assert!(confirmed.starts_with("HTTP/1.1 201 "), "{confirmed}");

    let logs = gateway.stop();
    let began = lines(&logs, "buffering began");
    assert_eq!(began.len(), 1, "{logs}");
    assert_eq!(began[0]["level"], "WARN");
    let ended = lines(&logs, "buffering ended");
    assert_eq!(ended.len(), 1, "{logs}");
    assert_eq!(ended[0]["level"], "INFO");
    assert_eq!(ended[0]["passed_on"], 4);
    assert_lost(&logs, &[], "");
    assert!(!logs.contains(KEY) && !logs.contains("github.com/example/project"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repeats_a_delivery_whose_answer_was_lost_under_the_same_identity() {
    let (port, address) = reserved_port();
    let ledger = Ledger::start(port, |_, attempt| {
        (attempt == 1).then_some(Fault::LostAnswer)
    });
    let gateway = start(address, |_| {});
    assert_kept(&submit(&gateway, ATTESTATIONS, &attestation()));
    assert_kept(&submit(&gateway, COMMIT_LINKS, &link('a')));

    let stored = ledger.stored(2).await;
    let attempts = ledger.records.attempts.lock().unwrap().clone();
    assert_eq!(attempts.len(), 3);
    assert_eq!(attempts[0], attempts[1]);
    assert_eq!(attempts[0], stored[0].1);
    sleep(Duration::from_millis(200)).await;
    let logs = gateway.stop();
    assert_eq!(
        lines(&logs, "buffering began")[0]["reason"],
        "ledger_timeout"
    );
    assert_eq!(lines(&logs, "buffering ended")[0]["passed_on"], 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn moves_deliveries_that_always_cause_a_server_error_behind_the_others() {
    let (port, address) = reserved_port();
    let gateway = start(address, |_| {});
    for commit in ['e', 'f', 'a', 'b', 'c'] {
        keep(&gateway, commit);
    }
    let ledger = Ledger::start(port, |body, _| {
        matches!(commit(body), 'e' | 'f')
            .then_some(Fault::Status(StatusCode::INTERNAL_SERVER_ERROR))
    });

    assert_eq!(ledger.stored_commits(3).await, ['a', 'b', 'c']);
    assert_lost(&gateway.stop(), &[], "");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keeps_the_order_through_an_outage_answered_with_server_errors() {
    let (port, address) = reserved_port();
    let ledger = Ledger::start(port, |_, attempt| {
        (attempt <= 3).then_some(Fault::Status(StatusCode::SERVICE_UNAVAILABLE))
    });
    let gateway = start(address, |_| {});
    for commit in ['a', 'b', 'c'] {
        keep(&gateway, commit);
    }

    assert_eq!(ledger.stored_commits(3).await, ['a', 'b', 'c']);
    drop(gateway);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gives_up_a_delivery_that_the_ledger_refuses() {
    let (port, address) = reserved_port();
    let gateway = start(address, |_| {});
    let refused = keep(&gateway, 'e');
    keep(&gateway, 'a');
    let ledger = Ledger::start(port, |body, _| {
        (commit(body) == 'e').then_some(Fault::Status(StatusCode::BAD_REQUEST))
    });

    assert_eq!(ledger.stored_commits(1).await, ['a']);
    sleep(Duration::from_millis(200)).await;
    assert_eq!(ledger.records.attempts.lock().unwrap().len(), 2);
    let logs = gateway.stop();
    assert_lost(&logs, &[refused], "delivery_refused");
    assert_eq!(lines(&logs, "buffering ended")[0]["passed_on"], 1);
}

#[test]
fn refuses_what_a_full_buffer_cannot_hold() {
    let gateway = start(UNREACHABLE, |command| {
        command.env("GATEWAY_BUFFER_MAX_BYTES", "500");
    });
    keep(&gateway, 'a');
    let refused = submit(&gateway, COMMIT_LINKS, &link('b'));
    assert!(refused.starts_with("HTTP/1.1 503 "), "{refused}");
    assert!(refused.contains("\r\nx-reason: ledger_unreachable\r\n"));
}

#[test]
fn gives_up_expired_deliveries() {
    let gateway = start(UNREACHABLE, |command| {
        command.env("GATEWAY_BUFFER_MAX_AGE_SECONDS", "1");
    });
    let expired = [keep(&gateway, 'a'), keep(&gateway, 'b')];
    std::thread::sleep(Duration::from_secs(4));
    let logs = gateway.stop();
    assert_lost(&logs, &expired, "delivery_expired");
    assert_eq!(
        lines(&logs, "buffering began")[0]["reason"],
        "ledger_unreachable"
    );
    assert_eq!(lines(&logs, "buffering ended")[0]["passed_on"], 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn passes_on_what_it_holds_when_it_is_terminated() {
    let (port, address) = reserved_port();
    let mut gateway = start(address, |_| {});
    keep(&gateway, 'a');
    keep(&gateway, 'b');
    // By then the gateway pauses for longer than it takes to terminate it.
    sleep(Duration::from_millis(1700)).await;
    let ledger = Ledger::start(port, |_, _| None);
    terminate(&mut gateway);

    assert_eq!(ledger.stored_commits(2).await, ['a', 'b']);
    let logs = gateway.stop();
    assert_lost(&logs, &[], "");
    assert_eq!(lines(&logs, "buffering ended")[0]["passed_on"], 2);
}

#[test]
fn names_what_is_lost_when_it_is_terminated_during_the_outage() {
    let mut gateway = start(UNREACHABLE, |_| {});
    let lost = [keep(&gateway, 'a'), keep(&gateway, 'b')];
    terminate(&mut gateway);
    assert_lost(&gateway.stop(), &lost, "gateway_stopped");
}

/// A directory of its own for each test, removed when the test ends.
struct BufferDirectory(PathBuf);

impl BufferDirectory {
    fn new(test: &str) -> Self {
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("buffer-{test}"));
        let _ = fs::remove_dir_all(&path);
        Self(path)
    }

    fn gateway(&self, ledger: SocketAddr) -> Gateway {
        start(ledger, |command| {
            command.env("GATEWAY_BUFFER_DIRECTORY", &self.0);
        })
    }

    fn deliveries(&self) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(&self.0)
            .expect("read the buffer directory")
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| {
                name.contains("-commit-link-")
                    || name.contains("-push-")
                    || name.contains("-attestation-")
            })
            .collect();
        names.sort();
        names
    }
}

impl Drop for BufferDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn passes_on_what_a_killed_gateway_left_in_its_directory() {
    let directory = BufferDirectory::new("killed");
    let (port, address) = reserved_port();
    let killed = directory.gateway(address);
    let before = now();
    for (path, body) in [
        (ATTESTATIONS, attestation()),
        (COMMIT_LINKS, link('a')),
        (PUSHES, push()),
    ] {
        assert_kept(&submit(&killed, path, &body));
    }
    let after = now();
    killed.stop();
    let left = directory.deliveries();
    assert_eq!(left.len(), 3);
    for name in left {
        let mode = fs::metadata(directory.0.join(name))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    fs::write(directory.0.join("notes.txt"), "").unwrap();
    fs::write(directory.0.join("unfinished.tmp"), "").unwrap();
    fs::create_dir(directory.0.join("lost+found")).unwrap();

    let gateway = directory.gateway(address);
    // The outage lasts, so a new report joins the restored ones.
    keep(&gateway, 'b');
    let ledger = Ledger::start(port, |_, _| None);
    let stored = ledger.stored(4).await;
    let paths: Vec<_> = stored.iter().map(|(path, _)| path.as_str()).collect();
    assert_eq!(paths, [ATTESTATIONS, COMMIT_LINKS, PUSHES, COMMIT_LINKS]);
    for (_, body) in &stored[..3] {
        let received_at = body["received_at"].as_str().unwrap();
        assert!(*before <= *received_at && *received_at <= *after, "{body}");
        assert_eq!(body["sender"], "build");
    }
    sleep(Duration::from_millis(200)).await;
    assert_eq!(directory.deliveries(), Vec::<String>::new());
    assert!(!directory.0.join("unfinished.tmp").exists());
    let logs = gateway.stop();
    assert_eq!(
        lines(&logs, "buffered deliveries restored")[0]["deliveries"],
        3
    );
    assert_eq!(
        lines(&logs, "file in the buffer directory ignored")[0]["file"],
        "notes.txt"
    );
    assert_eq!(lines(&logs, "buffering ended")[0]["passed_on"], 4);
}

#[test]
fn keeps_what_it_holds_in_its_directory_when_it_is_terminated() {
    let directory = BufferDirectory::new("terminated");
    let mut gateway = directory.gateway(UNREACHABLE);
    keep(&gateway, 'a');
    keep(&gateway, 'b');
    terminate(&mut gateway);
    let logs = gateway.stop();
    assert_lost(&logs, &[], "");
    assert_eq!(
        lines(&logs, "buffered deliveries wait for the next start")[0]["deliveries"],
        2
    );
    assert_eq!(directory.deliveries().len(), 2);
}

#[test]
fn counts_the_age_of_a_report_across_a_restart() {
    let directory = BufferDirectory::new("expired");
    let killed = directory.gateway(UNREACHABLE);
    let expired = [keep(&killed, 'a')];
    killed.stop();
    std::thread::sleep(Duration::from_millis(1100));
    let gateway = start(UNREACHABLE, |command| {
        command
            .env("GATEWAY_BUFFER_DIRECTORY", &directory.0)
            .env("GATEWAY_BUFFER_MAX_AGE_SECONDS", "1");
    });
    std::thread::sleep(Duration::from_millis(1500));
    assert_lost(&gateway.stop(), &expired, "delivery_expired");
    assert_eq!(directory.deliveries(), Vec::<String>::new());
}

#[test]
fn holds_a_report_in_memory_when_its_directory_fails() {
    let directory = BufferDirectory::new("failing");
    let mut gateway = directory.gateway(UNREACHABLE);
    fs::remove_dir_all(&directory.0).unwrap();
    let lost = [keep(&gateway, 'a')];
    terminate(&mut gateway);
    let logs = gateway.stop();
    let failed = lines(&logs, "delivery not written, it is held in memory only");
    assert_eq!(failed.len(), 1, "{logs}");
    assert_eq!(failed[0]["level"], "ERROR");
    assert_lost(&logs, &lost, "gateway_stopped");
}

#[test]
fn refuses_a_directory_that_another_instance_uses() {
    let directory = BufferDirectory::new("shared");
    let _first = directory.gateway(UNREACHABLE);
    let second = support::command(env!("CARGO_BIN_EXE_gateway"))
        .env("GATEWAY_BIND_ADDR", "127.0.0.1:0")
        .env("GATEWAY_LEDGER_URL", format!("http://{UNREACHABLE}"))
        .env("GATEWAY_BUFFER_DIRECTORY", &directory.0)
        .output()
        .expect("start a second gateway");
    failed_start::assert_failed_start(&second, "GATEWAY_BUFFER_DIRECTORY");
}
