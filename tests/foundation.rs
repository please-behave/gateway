//! @verifies REQ-0001, REQ-0002, REQ-0003, REQ-0004, REQ-0022, REQ-0023, REQ-0027, REQ-0029

#[path = "support/failed_start.rs"]
mod failed_start;
#[path = "support/free_port.rs"]
mod free_port;
mod support;
use free_port::unused_address;

use std::{
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    process::Output,
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use axum::{Router, routing::get};
use failed_start::assert_failed_start;
use gateway::{Config, IngestConfig, app, with_limits};
use support::http::{UNREACHABLE, request, start_gateway};

#[test]
fn rejects_invalid_configuration() {
    for (name, value) in [
        ("GATEWAY_LEDGER_URL", ""),
        ("GATEWAY_LEDGER_URL", " "),
        ("GATEWAY_LEDGER_URL", "not a URL"),
        ("GATEWAY_LEDGER_URL", "http://ledger.test:99999"),
        (
            "GATEWAY_LEDGER_URL",
            "http://user:fixture-secret@ledger.test",
        ),
        ("GATEWAY_BIND_ADDR", "not a socket address"),
        ("GATEWAY_MAX_BODY_BYTES", "0"),
        ("GATEWAY_REQUEST_TIMEOUT_MS", "-1"),
    ] {
        let output = support::command(env!("CARGO_BIN_EXE_gateway"))
            .env("GATEWAY_LEDGER_URL", "http://ledger.test")
            .env(name, value)
            .output()
            .expect("run gateway");

        assert_failed_start(&output, name);
        assert!(!String::from_utf8_lossy(&output.stderr).contains("fixture-secret"));
    }
}

#[test]
fn treats_empty_optional_variables_as_unset_and_keeps_authentication_closed() {
    for value in ["", " "] {
        let gateway = start_gateway(1024, 1000, |command| {
            for name in support::VARIABLES {
                if !matches!(name, "GATEWAY_LEDGER_URL" | "GATEWAY_BIND_ADDR") {
                    command.env(name, value);
                }
            }
        });
        let unauthenticated = "POST /v1/attestations HTTP/1.1\r\nHost: test\r\nConnection: close\r\nContent-Length: 2\r\n";
        for authorization in [
            "",
            "Authorization: Bearer \r\n",
            "Authorization: Bearer x\r\n",
        ] {
            let response = request(
                gateway.address,
                &format!("{unauthenticated}{authorization}\r\n{{}}"),
            );
            assert!(response.starts_with("HTTP/1.1 401"), "{response}");
        }
    }
}

#[test]
fn serves_health_and_refuses_unsupported_requests() {
    let gateway = start_gateway(1024, 1000, |_| {});

    let health = request(
        gateway.address,
        "GET /healthz HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n",
    );
    let ready = request(
        gateway.address,
        "GET /readyz HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n",
    );
    let missing = request(
        gateway.address,
        "GET /missing HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n",
    );
    let method = request(
        gateway.address,
        "POST /healthz HTTP/1.1\r\nHost: test\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
    );
    let head = request(
        gateway.address,
        "HEAD /readyz HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n",
    );

    assert!(health.starts_with("HTTP/1.1 204"));
    assert!(ready.starts_with("HTTP/1.1 204"));
    assert!(missing.starts_with("HTTP/1.1 404"));
    assert!(method.starts_with("HTTP/1.1 405"));
    assert!(head.starts_with("HTTP/1.1 405"));
    assert!(head.contains("\r\nallow: GET\r\n"));
    let _ = gateway.stop();
}

#[test]
fn enforces_request_body_limit_and_redacts_authorization() {
    let secret = "fixture-secret";
    let gateway = start_gateway(3, 1000, |_| {});
    let health = request(
        gateway.address,
        &format!(
            "GET /healthz?token={secret} HTTP/1.1\r\nHost: test\r\nAuthorization: Bearer {secret}\r\nX-Request-Id: {secret}\r\nConnection: close\r\n\r\n"
        ),
    );
    let response = request(
        gateway.address,
        &format!(
            "GET /healthz HTTP/1.1\r\nHost: test\r\nAuthorization: Bearer {secret}\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody"
        ),
    );
    let chunked = request(
        gateway.address,
        "GET /readyz HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n",
    );
    let missing = request(
        gateway.address,
        &format!("{secret} /{secret} HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n"),
    );
    let logs = gateway.stop();

    assert!(health.starts_with("HTTP/1.1 204"));
    assert!(response.starts_with("HTTP/1.1 413"));
    assert!(chunked.starts_with("HTTP/1.1 413"), "{chunked}");
    assert!(missing.starts_with("HTTP/1.1 404"));
    assert!(!health.contains(secret));
    assert!(!logs.contains(secret));
    assert!(!logs.to_ascii_lowercase().contains("authorization"));
    let request_id = response
        .lines()
        .find_map(|line| line.strip_prefix("x-request-id: "))
        .expect("gateway sets the request ID");
    assert!(
        logs.lines().any(|line| line.starts_with('{')
            && line.contains(&format!("\"request_id\":\"{request_id}\""))),
        "logs: {logs}"
    );
}

#[test]
fn times_out_an_incomplete_request_body() {
    let gateway = start_gateway(1024, 100, |_| {});
    let response = request(
        gateway.address,
        "GET /readyz HTTP/1.1\r\nHost: test\r\nContent-Length: 4\r\nConnection: close\r\n\r\na",
    );

    assert!(response.starts_with("HTTP/1.1 408"), "{response}");
}

#[cfg(unix)]
#[test]
fn shuts_down_gracefully_on_sigterm() {
    let mut gateway = start_gateway(1024, 1000, |_| {});
    let signal = support::command("kill")
        .args(["-TERM", &gateway.child.id().to_string()])
        .status()
        .expect("send SIGTERM");
    assert!(signal.success());

    for _ in 0..100 {
        if let Some(status) = gateway.child.try_wait().expect("check gateway exit") {
            assert!(status.success(), "gateway exited with {status}");
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("gateway did not exit after SIGTERM");
}

#[tokio::test]
async fn enforces_request_timeout() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test server");
    let config = Config {
        bind_addr: listener.local_addr().expect("read test server address"),
        ledger_url: "http://ledger.test".to_owned(),
        max_body_bytes: 1024,
        request_timeout: Duration::from_millis(10),
        ingest: IngestConfig::default(),
    };
    let router = with_limits(
        Router::new().route(
            "/slow",
            get(|| async {
                tokio::time::sleep(Duration::from_millis(100)).await;
                "done"
            }),
        ),
        &config,
    );
    let server = tokio::spawn(async move { axum::serve(listener, router).await });

    let response = tokio::task::spawn_blocking(move || {
        request(
            config.bind_addr,
            "GET /slow HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n",
        )
    })
    .await
    .expect("join request");
    server.abort();

    assert!(response.starts_with("HTTP/1.1 408"));
}

#[test]
fn application_can_be_constructed_from_valid_configuration() {
    let config = Config {
        bind_addr: unused_address(),
        ledger_url: "https://ledger.test".to_owned(),
        max_body_bytes: 1024,
        request_timeout: Duration::from_secs(1),
        ingest: IngestConfig::default(),
    };
    assert!(app(&config).is_ok());
}

fn healthcheck(bind_addr: &str) -> Output {
    support::command(env!("CARGO_BIN_EXE_gateway"))
        .arg("healthcheck")
        .env("GATEWAY_BIND_ADDR", bind_addr)
        // A proxy must not divert the loopback request.
        .env("HTTP_PROXY", "http://proxy.test:3128")
        .output()
        .expect("run health check")
}

fn answer_once(listener: TcpListener, status: &'static str) -> JoinHandle<String> {
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept health check");
        let mut lines = BufReader::new(&stream).lines();
        let request_line = lines.next().expect("request line").expect("read request");
        for line in lines {
            if line.expect("read request headers").is_empty() {
                break;
            }
        }
        write!(
            stream,
            "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        .expect("answer health check");
        request_line
    })
}

fn assert_ready(output: &Output) {
    let error = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{error}");
    assert!(error.is_empty(), "{error}");
}

fn assert_not_ready(output: &Output, cause: &str) {
    let error = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{error}");
    assert_eq!(error.lines().count(), 1, "{error}");
    assert!(error.contains(cause), "{error}");
}

#[test]
fn succeeds_on_a_ready_instance() {
    let gateway = start_gateway(1024, 1000, |_| {});

    assert_ready(&healthcheck(&gateway.address.to_string()));
}

#[test]
fn fails_without_a_listener() {
    assert_not_ready(
        &healthcheck(&UNREACHABLE.to_string()),
        "readiness request failed",
    );
}

#[test]
fn fails_on_a_failure_status() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind stub");
    let address = listener.local_addr().expect("stub address");
    let stub = answer_once(listener, "503 Service Unavailable");

    assert_not_ready(&healthcheck(&address.to_string()), "503");
    assert_eq!(stub.join().expect("stub"), "GET /readyz HTTP/1.1");
}

#[test]
fn gives_up_on_a_listener_that_never_answers() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind silent listener");
    let address = listener.local_addr().expect("listener address");
    let started = Instant::now();

    assert_not_ready(&healthcheck(&address.to_string()), "timed out");
    assert!(started.elapsed() >= Duration::from_secs(2));
    assert!(started.elapsed() < Duration::from_secs(10));
}

#[test]
fn reaches_an_ipv6_bind_address() {
    let listener = TcpListener::bind("[::1]:0").expect("bind IPv6 stub");
    let address = listener.local_addr().expect("stub address");
    let stub = answer_once(listener, "204 No Content");

    assert_ready(&healthcheck(&address.to_string()));
    stub.join().expect("stub");
}

#[test]
fn asks_loopback_when_bound_to_all_interfaces() {
    for (loopback, all_interfaces) in [("127.0.0.1:0", "0.0.0.0"), ("[::1]:0", "[::]")] {
        let listener = TcpListener::bind(loopback).expect("bind stub");
        let port = listener.local_addr().expect("stub address").port();
        let stub = answer_once(listener, "204 No Content");

        assert_ready(&healthcheck(&format!("{all_interfaces}:{port}")));
        stub.join().expect("stub");
    }
}

#[test]
fn rejects_an_invalid_bind_address() {
    assert_not_ready(&healthcheck("not a socket address"), "GATEWAY_BIND_ADDR");
}
