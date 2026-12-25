use std::{
    collections::HashMap,
    fmt::{self, Write},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};

use anyhow::{Result, anyhow, bail};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{FromRequest, Request, State},
    http::{
        HeaderMap, StatusCode,
        header::{AUTHORIZATION, RETRY_AFTER, WWW_AUTHENTICATE},
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::post,
};
use rand::{TryRng, rngs::SysRng};
use serde_json::json;
use sha2::{Digest, Sha256};
use subtle::{ConditionallySelectable, ConstantTimeEq};
use tokio::time::{Instant as Deadline, timeout_at};
use tower_http::{limit::RequestBodyLimitLayer, request_id::RequestId};

use crate::{
    Config,
    buffer::{Buffer, BufferLimits, Delivery},
    github_oidc::{self, GitHubOidc, GitHubOidcConfig},
    ledger::{FactReceipt, MAX_LEDGER_BODY_BYTES, Receipt, ReportReceipt},
    optional,
    policy_registration::{self, PolicyLimits},
    positive,
    reason::Reason,
    registration::{RegistrationKind, StrictJson, encode_envelope},
};

const SCHEMA: &[u8] = include_bytes!("../why/contracts/ingest/attestation.schema.json");
const COMMIT_LINK_SCHEMA: &[u8] = include_bytes!("../why/contracts/ingest/commit-link.schema.json");
const PUSH_SCHEMA: &[u8] = include_bytes!("../why/contracts/ingest/push.schema.json");
const RELEASE_SCHEMA: &[u8] = include_bytes!("../why/contracts/ingest/release-fact.schema.json");
const DEPLOYMENT_SCHEMA: &[u8] =
    include_bytes!("../why/contracts/ingest/deployment-fact.schema.json");
const RATE_WINDOW: Duration = Duration::from_secs(60);
const MAX_PUSH_RUN_IDS: usize = 1000;
const DEFAULT_REQUESTS_PER_MINUTE: usize = 60;

#[derive(Clone)]
pub struct IngestConfig {
    keys: Vec<ApiKey>,
    github_oidc: Option<GitHubOidcConfig>,
    requests_per_minute: usize,
    pub(crate) policy_limits: PolicyLimits,
    pub(crate) buffer_limits: BufferLimits,
}

impl Default for IngestConfig {
    fn default() -> Self {
        Self {
            keys: Vec::new(),
            github_oidc: None,
            requests_per_minute: DEFAULT_REQUESTS_PER_MINUTE,
            policy_limits: PolicyLimits::default(),
            buffer_limits: BufferLimits::default(),
        }
    }
}

impl fmt::Debug for IngestConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IngestConfig")
            .field("key_count", &self.keys.len())
            .field("github_oidc_enabled", &self.github_oidc.is_some())
            .field("requests_per_minute", &self.requests_per_minute)
            .field("policy_limits", &self.policy_limits)
            .field("buffer_limits", &self.buffer_limits)
            .finish()
    }
}

impl IngestConfig {
    pub(crate) fn from_env() -> Result<Self> {
        let entries = optional("GATEWAY_API_KEYS")?.unwrap_or_default();
        let keys = if entries.is_empty() {
            Vec::new()
        } else {
            parse_keys(&entries)?
        };
        let requests_per_minute =
            positive("GATEWAY_RATE_LIMIT_PER_MINUTE", DEFAULT_REQUESTS_PER_MINUTE)?;
        Ok(Self {
            keys,
            github_oidc: GitHubOidcConfig::from_env()?,
            requests_per_minute,
            policy_limits: PolicyLimits::from_env()?,
            buffer_limits: BufferLimits::from_env()?,
        })
    }

    #[cfg(test)]
    pub(crate) fn for_tests(entries: &str, requests_per_minute: usize) -> Self {
        Self {
            keys: parse_keys(entries).expect("valid fixture API keys"),
            requests_per_minute,
            ..Self::default()
        }
    }

    pub(crate) fn github_oidc(&self) -> Result<Option<GitHubOidc>> {
        self.github_oidc.clone().map(GitHubOidc::new).transpose()
    }
}

#[derive(Clone)]
struct SenderLabel(Arc<str>);

impl SenderLabel {
    fn parse(label: &str) -> Option<Self> {
        (!label.is_empty()
            && label.len() <= 128
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')))
        .then(|| Self(Arc::from(label)))
    }
}

#[derive(Clone)]
struct ApiKey {
    sender: SenderLabel,
    hash: [u8; 32],
}

fn parse_keys(entries: &str) -> Result<Vec<ApiKey>> {
    let mut keys: Vec<ApiKey> = Vec::new();
    for entry in entries.split(',') {
        let Some(key) = parse_key(entry) else {
            bail!(
                "GATEWAY_API_KEYS must contain comma-separated <sender>:<SHA-256 hex hash> entries"
            );
        };
        if keys
            .iter()
            .any(|other| bool::from(other.hash.ct_eq(&key.hash)))
        {
            bail!("GATEWAY_API_KEYS must not contain duplicate key hashes");
        }
        keys.push(key);
    }
    Ok(keys)
}

fn parse_key(entry: &str) -> Option<ApiKey> {
    let (label, hex) = entry.split_once(':')?;
    let sender = SenderLabel::parse(label)?;
    let mut hash = [0; 32];
    if hex.len() != hash.len() * 2 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    for (index, byte) in hash.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(ApiKey { sender, hash })
}

pub fn keygen(label: &str) -> Result<()> {
    let Some(sender) = SenderLabel::parse(label) else {
        bail!("sender must be 1 to 128 ASCII letters, digits, dots, underscores or hyphens");
    };
    let mut random = [0u8; 32];
    if SysRng.try_fill_bytes(&mut random).is_err() {
        bail!("failed to generate a key from the operating system's random source");
    }
    let mut key = String::with_capacity(random.len() * 2);
    for byte in random {
        write!(key, "{byte:02x}")?;
    }
    let hash = Sha256::digest(key.as_bytes());
    println!(
        "Key: {key}\nGATEWAY_API_KEYS entry: {}:{}",
        sender.0,
        hex(&hash)
    );
    Ok(())
}

struct Ingest {
    keys: Vec<ActiveKey>,
    github_oidc: Option<GitHubOidc>,
    repository_windows: Mutex<RepositoryWindows>,
    requests_per_minute: usize,
    validator: jsonschema::Validator,
    commit_link_validator: jsonschema::Validator,
    push_validator: jsonschema::Validator,
    registration_validator: jsonschema::Validator,
    rule_set_registration_validator: jsonschema::Validator,
    target_registration_validator: jsonschema::Validator,
    policy_registration_validator: jsonschema::Validator,
    policy_limits: PolicyLimits,
    release_validator: jsonschema::Validator,
    deployment_validator: jsonschema::Validator,
    buffer: Arc<Buffer>,
    request_timeout: Duration,
}

#[derive(Clone)]
struct Admitted {
    sender: Arc<str>,
    github_oidc: bool,
    branch_ref: Option<Arc<str>>,
    ci_run_url: Option<Arc<str>>,
    deadline: Deadline,
}

#[derive(Clone, Copy)]
enum Admission {
    Any,
    Oidc,
    OidcBranch,
}

impl Admitted {
    fn auth_method(&self) -> &'static str {
        if self.github_oidc {
            "github_oidc"
        } else {
            "api_key"
        }
    }

    fn required_repository(&self) -> Option<&str> {
        self.github_oidc.then_some(&self.sender)
    }

    fn owns(&self, document: &serde_json::Value) -> bool {
        self.required_repository()
            .is_none_or(|repository| document["repository"].as_str() == Some(repository))
    }
}

struct ActiveKey {
    key: ApiKey,
    window: Mutex<Option<RateWindow>>,
}

struct RateWindow {
    start: Instant,
    used: usize,
}

impl RateWindow {
    fn new(now: Instant) -> Self {
        Self {
            start: now,
            used: 0,
        }
    }

    fn admit(&mut self, allowance: usize, now: Instant) -> Result<(), u64> {
        let mut elapsed = now.duration_since(self.start);
        if elapsed >= RATE_WINDOW {
            *self = Self::new(now);
            elapsed = Duration::ZERO;
        }
        if self.used >= allowance {
            let remaining = RATE_WINDOW.saturating_sub(elapsed);
            return Err(remaining.as_secs() + u64::from(remaining.subsec_nanos() != 0));
        }
        self.used += 1;
        Ok(())
    }
}

#[derive(Default)]
struct RepositoryWindows {
    windows: HashMap<Arc<str>, RateWindow>,
    next_cleanup: Option<Instant>,
}

impl RepositoryWindows {
    fn admit(&mut self, sender: &Arc<str>, allowance: usize) -> Result<(), u64> {
        let now = Instant::now();
        if self.next_cleanup.is_none_or(|cleanup| now >= cleanup) {
            self.windows
                .retain(|_, window| now.duration_since(window.start) < RATE_WINDOW);
            self.next_cleanup = Some(now + RATE_WINDOW);
        }
        self.windows
            .entry(Arc::clone(sender))
            .or_insert_with(|| RateWindow::new(now))
            .admit(allowance, now)
    }
}

impl Ingest {
    fn authenticate(&self, credential: &str) -> Option<&ActiveKey> {
        let hash = Sha256::digest(credential.as_bytes());
        let hash: [u8; 32] = hash.into();
        // Scan every configured digest and select the matching slot without an
        // early return or a branch on each comparison.
        let mut slot = 0;
        for (index, active) in self.keys.iter().enumerate() {
            slot =
                u64::conditional_select(&slot, &(index as u64 + 1), active.key.hash.ct_eq(&hash));
        }
        slot.checked_sub(1)
            .and_then(|index| usize::try_from(index).ok())
            .and_then(|index| self.keys.get(index))
    }
}

fn bearer_key(headers: &HeaderMap) -> Result<&str, Reason> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let value = values.next().ok_or(Reason::CredentialMissing)?;
    let (scheme, key) = value
        .to_str()
        .ok()
        .and_then(|value| value.split_once(' '))
        .ok_or(Reason::CredentialMalformed)?;
    let key = key.trim_start_matches(' ');
    (values.next().is_none()
        && scheme.eq_ignore_ascii_case("Bearer")
        && !key.is_empty()
        && !key.bytes().any(|byte| byte.is_ascii_whitespace()))
    .then_some(key)
    .ok_or(Reason::CredentialMalformed)
}

pub(crate) fn routes(
    config: &Config,
    buffer: &Arc<Buffer>,
    github_oidc: Option<GitHubOidc>,
) -> Result<Router> {
    let validator = bundled_validator(SCHEMA, "attestation")?;
    let release_validator = bundled_validator(RELEASE_SCHEMA, "release fact")?;
    let deployment_validator = bundled_validator(DEPLOYMENT_SCHEMA, "deployment fact")?;
    let state = Arc::new(Ingest {
        keys: config
            .ingest
            .keys
            .iter()
            .cloned()
            .map(|key| ActiveKey {
                key,
                window: Mutex::new(None),
            })
            .collect(),
        github_oidc,
        repository_windows: Mutex::default(),
        requests_per_minute: config.ingest.requests_per_minute,
        validator,
        commit_link_validator: bundled_validator(COMMIT_LINK_SCHEMA, "commit link")?,
        push_validator: bundled_validator(PUSH_SCHEMA, "push record")?,
        registration_validator: RegistrationKind::Rules.validator()?,
        rule_set_registration_validator: RegistrationKind::RuleSets.validator()?,
        target_registration_validator: RegistrationKind::Targets.validator()?,
        policy_registration_validator: policy_registration::validator()?,
        policy_limits: config.ingest.policy_limits.clone(),
        release_validator,
        deployment_validator,
        buffer: Arc::clone(buffer),
        request_timeout: config.request_timeout,
    });

    let ingest_admission = middleware::from_fn_with_state((state.clone(), Admission::Any), admit);
    let oidc_admission = middleware::from_fn_with_state((state.clone(), Admission::Oidc), admit);
    let mut router = Router::new().route(
        "/v1/attestations",
        post(attest)
            .route_layer(RequestBodyLimitLayer::new(config.max_body_bytes))
            .route_layer(ingest_admission.clone()),
    );
    let ledger_body_limit = config.max_body_bytes.min(MAX_LEDGER_BODY_BYTES);

    for kind in [
        RegistrationKind::Rules,
        RegistrationKind::RuleSets,
        RegistrationKind::Targets,
    ] {
        router = router.route(
            kind.path(),
            post(register)
                .route_layer(axum::Extension(kind))
                .route_layer(RequestBodyLimitLayer::new(ledger_body_limit))
                .route_layer(oidc_admission.clone()),
        );
    }
    router = router.route(
        policy_registration::PATH,
        post(register_policies)
            .route_layer(RequestBodyLimitLayer::new(ledger_body_limit))
            .route_layer(middleware::from_fn_with_state(
                (state.clone(), Admission::OidcBranch),
                admit,
            )),
    );

    for receipt in [ReportReceipt::CommitLink, ReportReceipt::Push] {
        router = router.route(
            receipt.path(),
            post(record_commits)
                .route_layer(axum::Extension(receipt))
                .route_layer(RequestBodyLimitLayer::new(config.max_body_bytes))
                .route_layer(ingest_admission.clone()),
        );
    }
    for receipt in [FactReceipt::Release, FactReceipt::Deployment] {
        router = router.route(
            receipt.path(),
            post(record_fact)
                .route_layer(axum::Extension(receipt))
                .route_layer(RequestBodyLimitLayer::new(ledger_body_limit))
                .route_layer(oidc_admission.clone()),
        );
    }
    Ok(router.with_state(state))
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn bundled_validator(schema: &[u8], name: &str) -> Result<jsonschema::Validator> {
    let Json(schema) = Json::from_bytes(schema)
        .map_err(|error| anyhow!("bundled {name} schema is not JSON: {error}"))?;
    jsonschema::validator_for(&schema)
        .map_err(|error| anyhow!("bundled {name} schema is invalid: {error}"))
}

async fn admit(
    State((state, admission)): State<(Arc<Ingest>, Admission)>,
    mut request: Request,
    next: Next,
) -> Response {
    let deadline = Deadline::now() + state.request_timeout;
    let credential = match bearer_key(request.headers()) {
        Ok(credential) => credential,
        Err(reason) => return refused(reason),
    };
    let (sender, github_oidc, branch_ref, ci_run_url, allowance) = if let Some(oidc) =
        &state.github_oidc
        && github_oidc::is_compact_token(credential)
    {
        let verified = match oidc.authenticate(credential, deadline).await {
            Ok(verified) => verified,
            Err(reason) => return refused(reason),
        };
        if matches!(admission, Admission::OidcBranch) && verified.branch_ref.is_none() {
            return refused(Reason::OidcBranchMissing);
        }
        let sender = Arc::from(verified.sender);
        let allowance = lock(&state.repository_windows).admit(&sender, state.requests_per_minute);
        (
            sender,
            true,
            verified.branch_ref,
            verified.ci_run_url,
            allowance,
        )
    } else {
        let Some(active) = state.authenticate(credential) else {
            return refused(
                if state.github_oidc.is_none() && github_oidc::is_compact_token(credential) {
                    Reason::OidcDisabled
                } else {
                    Reason::ApiKeyUnknown
                },
            );
        };
        let mut window = lock(&active.window);
        let now = Instant::now();
        let allowance = window
            .get_or_insert_with(|| RateWindow::new(now))
            .admit(state.requests_per_minute, now);
        (
            Arc::clone(&active.key.sender.0),
            false,
            None,
            None,
            allowance,
        )
    };
    if let Err(seconds) = allowance {
        return ([(RETRY_AFTER, seconds.to_string())], Reason::RateLimited).into_response();
    }
    if !matches!(admission, Admission::Any) && !github_oidc {
        return Reason::OidcRequired.into_response();
    }
    request.headers_mut().remove(AUTHORIZATION);
    request.extensions_mut().insert(Admitted {
        sender,
        github_oidc,
        branch_ref,
        ci_run_url,
        deadline,
    });
    let response = next.run(request).await;
    if response.status() == StatusCode::PAYLOAD_TOO_LARGE {
        return Reason::BodyTooLarge.into_response();
    }
    response
}

fn refused(reason: Reason) -> Response {
    if reason.status() == StatusCode::UNAUTHORIZED {
        ([(WWW_AUTHENTICATE, "Bearer")], reason).into_response()
    } else {
        reason.into_response()
    }
}

// JSON Schema accepts 5.0 as an integer, but the ledger rejects every float.
fn has_float_duration(attestation: &serde_json::Value) -> bool {
    attestation["results"].as_array().is_some_and(|results| {
        results.iter().any(|result| {
            result
                .get("duration_ms")
                .is_some_and(|duration| duration.as_u64().is_none())
        })
    })
}

async fn attest(
    State(state): State<Arc<Ingest>>,
    axum::Extension(admitted): axum::Extension<Admitted>,
    axum::Extension(request_id): axum::Extension<RequestId>,
    request: Request,
) -> Response {
    let bytes = match read_body(request, admitted.deadline).await {
        Ok(bytes) => bytes,
        Err(reason) => return reason.into_response(),
    };
    let Ok(Json::<serde_json::Value>(mut attestation)) = Json::from_bytes(&bytes) else {
        return Reason::InvalidJson.into_response();
    };
    if !admitted.github_oidc
        && let Some(fields) = attestation.as_object_mut()
    {
        fields
            .entry("execution_points")
            .or_insert_with(|| serde_json::Value::Array(Vec::new()));
    }
    if !state.validator.is_valid(&attestation) || has_float_duration(&attestation) {
        return Reason::InvalidDocument.into_response();
    }
    let Some(attestation) = normalize_repository(attestation) else {
        return Reason::InvalidDocument.into_response();
    };
    let authorized = match admitted.required_repository() {
        Some(repository) => attestation["repository"].as_str() == Some(repository),
        None => attestation["execution_points"]
            .as_array()
            .is_some_and(|points| {
                !points.is_empty()
                    && points.iter().all(|point| {
                        matches!(
                            point.as_str(),
                            Some("pre-commit" | "commit-msg" | "pre-push")
                        )
                    })
            }),
    };
    if !authorized {
        return if admitted.github_oidc {
            Reason::RepositoryMismatch
        } else {
            Reason::ExecutionPointNotAllowed
        }
        .into_response();
    }
    if Deadline::now() >= admitted.deadline {
        return Reason::RequestTimeout.into_response();
    }

    let mut envelope = json!({
        "sender": admitted.sender.as_ref(),
        "auth_method": admitted.auth_method(),
        "attestation": attestation,
    });
    if let Some(ci_run_url) = &admitted.ci_run_url {
        envelope["ci_run_url"] = ci_run_url.as_ref().into();
    }
    deliver_report(
        &state,
        &admitted,
        request_id,
        ReportReceipt::Attestation,
        envelope,
    )
    .await
}

async fn deliver_report(
    state: &Ingest,
    admitted: &Admitted,
    request_id: RequestId,
    receipt: ReportReceipt,
    envelope: serde_json::Value,
) -> Response {
    match Delivery::new(receipt, envelope, request_id) {
        Ok(delivery) => state.buffer.deliver(delivery, admitted.deadline).await,
        Err(reason) => reason.into_response(),
    }
}

fn normalize_repository(mut document: serde_json::Value) -> Option<serde_json::Value> {
    let repository = document["repository"].as_str()?;
    document["repository"] = repository.to_lowercase().into();
    Some(document)
}

async fn register(
    State(state): State<Arc<Ingest>>,
    axum::Extension(admitted): axum::Extension<Admitted>,
    axum::Extension(request_id): axum::Extension<RequestId>,
    axum::Extension(kind): axum::Extension<RegistrationKind>,
    request: Request,
) -> Response {
    let bytes = match read_body(request, admitted.deadline).await {
        Ok(bytes) => bytes,
        Err(reason) => return reason.into_response(),
    };
    let validator = match kind {
        RegistrationKind::Rules => &state.registration_validator,
        RegistrationKind::RuleSets => &state.rule_set_registration_validator,
        RegistrationKind::Targets => &state.target_registration_validator,
    };
    let (body, receipt) = match kind.envelope(
        &bytes,
        validator,
        &admitted.sender,
        admitted.required_repository(),
    ) {
        Ok(envelope) => envelope,
        Err(reason) => return reason.into_response(),
    };
    deliver_once(&state, request_id, admitted.deadline, body, receipt).await
}

async fn register_policies(
    State(state): State<Arc<Ingest>>,
    axum::Extension(admitted): axum::Extension<Admitted>,
    axum::Extension(request_id): axum::Extension<RequestId>,
    request: Request,
) -> Response {
    let Some(branch_ref) = admitted.branch_ref.as_deref() else {
        return refused(Reason::OidcBranchMissing);
    };
    let bytes = match read_body(request, admitted.deadline).await {
        Ok(bytes) => bytes,
        Err(reason) => return reason.into_response(),
    };
    let (body, receipt) = match policy_registration::envelope(
        &bytes,
        &state.policy_registration_validator,
        &state.policy_limits,
        &admitted.sender,
        branch_ref,
    ) {
        Ok(envelope) => envelope,
        Err(reason) => return reason.into_response(),
    };
    deliver_once(&state, request_id, admitted.deadline, body, receipt).await
}

async fn deliver_once(
    state: &Ingest,
    request_id: RequestId,
    deadline: Deadline,
    body: Vec<u8>,
    receipt: impl Receipt,
) -> Response {
    if Deadline::now() >= deadline {
        return Reason::RequestTimeout.into_response();
    }
    state
        .buffer
        .ledger()
        .deliver(receipt, body, deadline, &request_id)
        .await
        .into_response()
}

async fn record_commits(
    State(state): State<Arc<Ingest>>,
    axum::Extension(admitted): axum::Extension<Admitted>,
    axum::Extension(request_id): axum::Extension<RequestId>,
    axum::Extension(receipt): axum::Extension<ReportReceipt>,
    request: Request,
) -> Response {
    let validator = match receipt {
        ReportReceipt::Attestation => &state.validator,
        ReportReceipt::CommitLink => &state.commit_link_validator,
        ReportReceipt::Push => &state.push_validator,
    };
    let record = match read_document(request, admitted.deadline, validator).await {
        Ok(record) => record,
        Err(reason) => return reason.into_response(),
    };
    if run_id_count(&record) > MAX_PUSH_RUN_IDS {
        return Reason::InvalidDocument.into_response();
    }
    let Some(mut record) = normalize_repository(record) else {
        return Reason::InvalidDocument.into_response();
    };
    if !admitted.owns(&record) {
        return Reason::RepositoryMismatch.into_response();
    }
    if Deadline::now() >= admitted.deadline {
        return Reason::RequestTimeout.into_response();
    }

    record["sender"] = admitted.sender.as_ref().into();
    deliver_report(&state, &admitted, request_id, receipt, record).await
}

async fn record_fact(
    State(state): State<Arc<Ingest>>,
    axum::Extension(admitted): axum::Extension<Admitted>,
    axum::Extension(request_id): axum::Extension<RequestId>,
    axum::Extension(receipt): axum::Extension<FactReceipt>,
    request: Request,
) -> Response {
    let validator = match receipt {
        FactReceipt::Release => &state.release_validator,
        FactReceipt::Deployment => &state.deployment_validator,
    };
    let mut fact = match read_document(request, admitted.deadline, validator).await {
        Ok(fact) => fact,
        Err(reason) => return reason.into_response(),
    };
    if matches!(receipt, FactReceipt::Release) && !admitted.owns(&fact) {
        return Reason::RepositoryMismatch.into_response();
    }

    fact["sender"] = admitted.sender.as_ref().into();
    fact["auth_method"] = admitted.auth_method().into();
    match encode_envelope(&fact) {
        Ok(body) => deliver_once(&state, request_id, admitted.deadline, body, receipt).await,
        Err(reason) => reason.into_response(),
    }
}

async fn read_document(
    request: Request,
    deadline: Deadline,
    validator: &jsonschema::Validator,
) -> Result<serde_json::Value, Reason> {
    let bytes = read_body(request, deadline).await?;
    let StrictJson(document) = serde_json::from_slice(&bytes).map_err(|_| Reason::InvalidJson)?;
    if validator.is_valid(&document) {
        Ok(document)
    } else {
        Err(Reason::InvalidDocument)
    }
}

fn run_id_count(push: &serde_json::Value) -> usize {
    push["commits"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|commit| commit["run_ids"].as_array())
        .map(Vec::len)
        .sum()
}

async fn read_body(request: Request, deadline: Deadline) -> Result<Bytes, Reason> {
    match timeout_at(deadline, Bytes::from_request(request, &())).await {
        Ok(Ok(bytes)) => Ok(bytes),
        Ok(Err(error)) => Err(Reason::for_unreadable_body(error.status())),
        Err(_) => Err(Reason::RequestTimeout),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        })
}
