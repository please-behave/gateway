use std::{collections::BTreeMap, time::Duration};

use anyhow::{Context, Result};
use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use reqwest::{Client, RequestBuilder, Url, header::CONTENT_TYPE};
use tokio::time::{Instant, timeout_at};
use tower_http::request_id::RequestId;

use crate::{Config, parse_ledger_url, reason::Reason};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RECEIPT_BYTES: usize = 1024;
pub(crate) const MAX_LEDGER_BODY_BYTES: usize = 2 * 1024 * 1024;

pub(crate) struct Ledger {
    client: Client,
    base: Url,
}

impl Ledger {
    pub(crate) fn new(config: &Config) -> Result<Self> {
        let mut base = parse_ledger_url(&config.ledger_url)?;
        base.set_query(None);
        base.set_fragment(None);
        let client = Client::builder()
            .connect_timeout(CONNECT_TIMEOUT.min(config.request_timeout))
            .timeout(config.request_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .no_proxy()
            .build()
            .context("failed to initialize the ledger HTTP client")?;
        Ok(Self { client, base })
    }

    pub(crate) async fn warn_unless_ready(&self) {
        let mut endpoint = self.base.clone();
        endpoint.set_path("/readyz");
        let ledger_status = match self.client.get(endpoint).send().await {
            Ok(response) if response.status().is_success() => return,
            Ok(response) => Some(response.status().as_u16()),
            Err(_) => None,
        };
        tracing::warn!(
            reason = Reason::LedgerUnreachable.code(),
            ledger_status,
            "ledger not ready at start"
        );
    }

    pub(crate) async fn deliver(
        &self,
        receipt: impl Receipt,
        body: Vec<u8>,
        deadline: Instant,
        request_id: &RequestId,
    ) -> Answer {
        let mut endpoint = self.base.clone();
        endpoint.set_path(receipt.path());
        let request = self
            .client
            .post(endpoint)
            .header(CONTENT_TYPE, "application/json")
            .header("x-request-id", request_id.header_value().clone())
            .body(body);
        timeout_at(deadline, send(request, receipt))
            .await
            .unwrap_or_else(|_| Answer::unavailable(Reason::LedgerTimeout))
    }
}

pub(crate) enum Answer {
    Final(Response),
    /// The ledger may take the same delivery later. It was not reached when no connection was
    /// established.
    Unavailable {
        reason: Reason,
        reached: bool,
    },
}

impl Answer {
    fn unavailable(reason: Reason) -> Self {
        Self::Unavailable {
            reason,
            reached: true,
        }
    }
}

impl IntoResponse for Answer {
    fn into_response(self) -> Response {
        match self {
            Self::Final(response) => response,
            Self::Unavailable { reason, .. } => reason.into_response(),
        }
    }
}

pub(crate) trait Receipt {
    const INVALID_MESSAGE: &'static str;

    fn path(&self) -> &'static str;
    fn max_bytes(&self) -> usize;
    fn accepts_status(&self, status: StatusCode) -> bool;
    fn decode(self, status: StatusCode, body: &[u8]) -> Option<Response>;
}

async fn send<R: Receipt>(request: RequestBuilder, receipt: R) -> Answer {
    let response = match request.send().await {
        Ok(response) => response,
        Err(error) if error.is_timeout() || error.is_connect() => {
            return Answer::Unavailable {
                reason: if error.is_timeout() {
                    Reason::LedgerTimeout
                } else {
                    Reason::LedgerUnreachable
                },
                reached: !error.is_connect(),
            };
        }
        Err(_) => return unreadable(),
    };
    let status = response.status();
    if status.is_server_error() {
        return Answer::unavailable(Reason::LedgerUnreachable);
    }
    if !receipt.accepts_status(status) {
        tracing::warn!(ledger_status = status.as_u16(), "unexpected ledger status");
        return Answer::Final(Reason::LedgerUnexpectedResponse.into_response());
    }

    match read_receipt(response, receipt.max_bytes()).await {
        Ok(Some(body)) => match receipt.decode(status, &body) {
            Some(response) => Answer::Final(response),
            None => invalid_receipt::<R>(),
        },
        Ok(None) => invalid_receipt::<R>(),
        Err(error) if error.is_timeout() => Answer::unavailable(Reason::LedgerTimeout),
        Err(_) => unreadable(),
    }
}

fn unreadable() -> Answer {
    tracing::warn!("unreadable ledger response");
    Answer::unavailable(Reason::LedgerUnexpectedResponse)
}

fn invalid_receipt<R: Receipt>() -> Answer {
    tracing::warn!("{}", R::INVALID_MESSAGE);
    Answer::Final(Reason::LedgerUnexpectedResponse.into_response())
}

async fn read_receipt(
    mut response: reqwest::Response,
    limit: usize,
) -> reqwest::Result<Option<Vec<u8>>> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if chunk.len() > limit - body.len() {
            return Ok(None);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Some(body))
}

/// The kinds of delivery that report what happened in a run.
#[derive(Clone, Copy)]
pub(crate) enum ReportReceipt {
    Attestation,
    CommitLink,
    Push,
}

impl ReportReceipt {
    const ALL: [Self; 3] = [Self::Attestation, Self::CommitLink, Self::Push];

    /// Names the kind in the buffer directory, which a later version reads.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Attestation => "attestation",
            Self::CommitLink => "commit-link",
            Self::Push => "push",
        }
    }

    pub(crate) fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.name() == name)
    }
}

impl Receipt for ReportReceipt {
    const INVALID_MESSAGE: &'static str = "invalid ledger creation receipt";

    fn path(&self) -> &'static str {
        match self {
            Self::Attestation => "/v1/attestations",
            Self::CommitLink => "/v1/commit-links",
            Self::Push => "/v1/pushes",
        }
    }

    fn max_bytes(&self) -> usize {
        MAX_RECEIPT_BYTES
    }

    fn accepts_status(&self, status: StatusCode) -> bool {
        status == StatusCode::CREATED
    }

    fn decode(self, status: StatusCode, body: &[u8]) -> Option<Response> {
        if !matches!(self, Self::Attestation) {
            return body.is_empty().then(|| status.into_response());
        }
        let Json(mut object) = Json::<BTreeMap<String, String>>::from_bytes(body).ok()?;
        let id = object.remove("id")?;
        (object.is_empty() && is_uuid_v7(&id))
            .then(|| (status, Json(BTreeMap::from([("id", id)]))).into_response())
    }
}

/// The ledger answers `200` when it took the same delivery before.
pub(crate) struct Repetition(pub(crate) ReportReceipt);

impl Receipt for Repetition {
    const INVALID_MESSAGE: &'static str = ReportReceipt::INVALID_MESSAGE;

    fn path(&self) -> &'static str {
        self.0.path()
    }

    fn max_bytes(&self) -> usize {
        self.0.max_bytes()
    }

    fn accepts_status(&self, status: StatusCode) -> bool {
        status == StatusCode::OK || self.0.accepts_status(status)
    }

    fn decode(self, status: StatusCode, body: &[u8]) -> Option<Response> {
        self.0.decode(status, body)
    }
}

#[derive(Clone, Copy)]
pub(crate) enum FactReceipt {
    Release,
    Deployment,
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct FactOutcome {
    outcome: FactOutcomeKind,
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum FactOutcomeKind {
    Created,
    Unchanged,
    Conflict,
}

impl Receipt for FactReceipt {
    const INVALID_MESSAGE: &'static str = "invalid ledger fact receipt";

    fn path(&self) -> &'static str {
        match self {
            Self::Release => "/v1/facts/releases",
            Self::Deployment => "/v1/facts/deployments",
        }
    }

    fn max_bytes(&self) -> usize {
        MAX_RECEIPT_BYTES
    }

    fn accepts_status(&self, status: StatusCode) -> bool {
        match status {
            StatusCode::CREATED | StatusCode::OK => true,
            StatusCode::CONFLICT => matches!(self, Self::Release),
            StatusCode::BAD_REQUEST => matches!(self, Self::Deployment),
            _ => false,
        }
    }

    fn decode(self, status: StatusCode, body: &[u8]) -> Option<Response> {
        if status == StatusCode::BAD_REQUEST {
            return body
                .is_empty()
                .then(|| Reason::TargetUnregistered.into_response());
        }
        let receipt: FactOutcome = serde_json::from_slice(body).ok()?;
        let expected = match receipt.outcome {
            FactOutcomeKind::Created => StatusCode::CREATED,
            FactOutcomeKind::Unchanged => StatusCode::OK,
            FactOutcomeKind::Conflict => StatusCode::CONFLICT,
        };
        (status == expected).then(|| {
            let mut response = (status, Json(receipt)).into_response();
            if status == StatusCode::CONFLICT {
                Reason::ReleaseConflict.mark(&mut response);
            }
            response
        })
    }
}

fn is_uuid_v7(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            14 => byte == b'7',
            19 => matches!(byte, b'8' | b'9' | b'a' | b'A' | b'b' | b'B'),
            _ => byte.is_ascii_hexdigit(),
        })
}
