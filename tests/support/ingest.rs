use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::mpsc::{self, Receiver},
    thread::{self, JoinHandle},
    time::Duration,
};

use super::request;

/// The request timeout of a gateway whose stand-in ledger never completes its answer. It also
/// covers admitting the request and reaching the ledger, so it leaves a busy machine room.
pub(crate) const STALLED_TIMEOUT_MS: u16 = 2000;

pub(crate) struct LedgerStub {
    pub(crate) address: SocketAddr,
    pub(crate) requests: Receiver<(Vec<String>, Vec<u8>)>,
    thread: Option<JoinHandle<()>>,
}

impl LedgerStub {
    pub(crate) fn start(status: u16, headers: String, body: String) -> Self {
        Self::serve(status, headers, move || body.clone())
    }

    pub(crate) fn serve(
        status: u16,
        headers: String,
        mut response_body: impl FnMut() -> String + Send + 'static,
    ) -> Self {
        Self::listen(move |stream| {
            let body = response_body();
            let response_headers = format!(
                "HTTP/1.1 {status} Response\r\nContent-Length: {}\r\nContent-Type: application/json\r\nConnection: close\r\n{headers}\r\n",
                body.len()
            );
            if stream.write_all(response_headers.as_bytes()).is_ok() {
                let _ = stream.write_all(body.as_bytes());
            }
        })
    }

    /// Sends only the given start of an answer and then waits until the gateway gives up.
    pub(crate) fn stalling(answer_start: &'static str) -> Self {
        Self::listen(move |stream| {
            if stream.write_all(answer_start.as_bytes()).is_ok() {
                stream
                    .set_read_timeout(Some(Duration::from_secs(30)))
                    .unwrap();
                let _ = stream.read(&mut [0]);
            }
        })
    }

    pub(crate) fn received(&self) -> bool {
        self.requests.recv_timeout(Duration::from_secs(10)).is_ok()
    }

    fn listen(mut respond: impl FnMut(&mut TcpStream) + Send + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind stand-in ledger");
        let address = listener.local_addr().unwrap();
        let (sender, requests) = mpsc::channel();
        let thread = thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.expect("accept ledger connection");
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut reader = BufReader::new(&mut stream);
                let mut headers_received = Vec::new();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).expect("read ledger headers") == 0 {
                        return;
                    }
                    if line == "\r\n" {
                        break;
                    }
                    headers_received.push(line.trim_end().to_owned());
                }
                // The gateway asks once at start whether the ledger is ready.
                if headers_received[0].starts_with("GET /readyz ") {
                    stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .expect("answer the readiness question");
                    continue;
                }
                let length = headers_received
                    .iter()
                    .find_map(|line| line.strip_prefix("content-length: "))
                    .expect("ledger request has content length")
                    .parse()
                    .unwrap();
                let mut request_body = vec![0; length];
                reader
                    .read_exact(&mut request_body)
                    .expect("read ledger envelope");
                sender.send((headers_received, request_body)).unwrap();
                respond(&mut stream);
            }
        });
        Self {
            address,
            requests,
            thread: Some(thread),
        }
    }

    pub(crate) fn reply(status: u16, body: &str) -> Self {
        Self::start(status, String::new(), body.into())
    }
}

impl Drop for LedgerStub {
    fn drop(&mut self) {
        let _ = TcpStream::connect(self.address)
            .map(|stream| stream.shutdown(std::net::Shutdown::Both));
        self.thread.take().unwrap().join().unwrap();
    }
}

pub(crate) fn post(
    address: SocketAddr,
    path: &str,
    key: Option<&str>,
    headers: &str,
    body: &str,
) -> String {
    let auth = key.map_or_else(String::new, |key| {
        format!("Authorization: Bearer {key}\r\n")
    });
    request(
        address,
        &format!(
            "POST {path} HTTP/1.1\r\nHost: test\r\nConnection: close\r\n{auth}{headers}Content-Length: {}\r\n\r\n{body}",
            body.len()
        ),
    )
}

pub(crate) fn header<'a>(response: &'a str, name: &str) -> Option<&'a str> {
    let head = response.split_once("\r\n\r\n")?.0;
    head.lines()
        .find_map(|line| line.strip_prefix(&format!("{name}: ")))
}

fn is_reason_syntax(value: &str) -> bool {
    value.len() <= 64
        && value.starts_with(|first: char| first.is_ascii_lowercase())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

pub(crate) fn expect_status(response: &str, status: u16) {
    assert!(
        response.starts_with(&format!("HTTP/1.1 {status} ")),
        "{response}"
    );
    if status >= 400 {
        assert_eq!(response.split_once("\r\n\r\n").unwrap().1, "", "{response}");
    }
    match (status, header(response, "x-reason")) {
        (401, reason) => assert_eq!(reason, None, "{response}"),
        (400.., Some(reason)) => assert!(is_reason_syntax(reason), "{response}"),
        (400.., None) => panic!("missing X-Reason: {response}"),
        (_, reason) => assert_eq!(reason, None, "{response}"),
    }
    assert!(response.contains("\r\nx-request-id: "), "{response}");
}

pub(crate) fn expect_reason(response: &str, status: u16, reason: &str) {
    expect_status(response, status);
    assert_eq!(header(response, "x-reason"), Some(reason), "{response}");
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        })
}
