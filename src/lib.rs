use std::{
    env,
    net::SocketAddr,
    ops::RangeInclusive,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, FromRequest, MatchedPath, Request},
    http::{Method, StatusCode, header::ALLOW},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::any,
};
use tower_http::{
    limit::RequestBodyLimitLayer,
    request_id::{MakeRequestId, MakeRequestUuid},
    timeout::TimeoutLayer,
};
use tracing::Instrument;
use tracing_subscriber::EnvFilter;

mod buffer;
mod github_oidc;
mod healthcheck;
mod ingest;
mod ledger;
mod policy_registration;
mod reason;
mod registration;

pub use healthcheck::healthcheck;
pub use ingest::{IngestConfig, keygen};

use buffer::Buffer;
use reason::Reason;

const DEFAULT_BIND_ADDR: &str = "0.0.0.0:8080";
const DEFAULT_MAX_BODY_BYTES: usize = 1_048_576;
const DEFAULT_REQUEST_TIMEOUT_MS: usize = 30_000;
const DEFAULT_LOG: &str = "info";
const PROBE_ROUTES: [&str; 2] = ["/healthz", "/readyz"];

#[derive(Clone, Debug)]
pub struct Config {
    pub bind_addr: SocketAddr,
    pub ledger_url: String,
    pub max_body_bytes: usize,
    pub request_timeout: Duration,
    pub ingest: IngestConfig,
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let bind_addr = bind_addr()?;
        let ledger_url = required("GATEWAY_LEDGER_URL")?;
        parse_ledger_url(&ledger_url)?;
        let max_body_bytes = positive("GATEWAY_MAX_BODY_BYTES", DEFAULT_MAX_BODY_BYTES)?;
        let request_timeout_ms =
            positive("GATEWAY_REQUEST_TIMEOUT_MS", DEFAULT_REQUEST_TIMEOUT_MS)?;

        Ok(Self {
            bind_addr,
            ledger_url,
            max_body_bytes,
            request_timeout: Duration::from_millis(request_timeout_ms as u64),
            ingest: IngestConfig::from_env()?,
        })
    }
}

fn bind_addr() -> Result<SocketAddr> {
    optional("GATEWAY_BIND_ADDR")?
        .unwrap_or_else(|| DEFAULT_BIND_ADDR.to_owned())
        .parse()
        .context("GATEWAY_BIND_ADDR must be a socket address, for example 0.0.0.0:8080")
}

pub fn app(config: &Config) -> Result<Router> {
    routes(config, &Buffer::new(config)?)
}

fn routes(config: &Config, buffer: &Arc<Buffer>) -> Result<Router> {
    gateway_routes(config, buffer, config.ingest.github_oidc()?)
}

fn gateway_routes(
    config: &Config,
    buffer: &Arc<Buffer>,
    github_oidc: Option<github_oidc::GitHubOidc>,
) -> Result<Router> {
    let health_routes = PROBE_ROUTES
        .into_iter()
        .fold(Router::new(), |router, route| {
            router.route(route, any(health))
        })
        .layer(RequestBodyLimitLayer::new(config.max_body_bytes))
        .layer(request_timeout(config));
    Ok(log_requests(health_routes.merge(ingest::routes(
        config,
        buffer,
        github_oidc,
    )?)))
}

pub fn with_limits(router: Router, config: &Config) -> Router {
    log_requests(
        router
            .layer(RequestBodyLimitLayer::new(config.max_body_bytes))
            .layer(request_timeout(config)),
    )
}

fn request_timeout(config: &Config) -> TimeoutLayer {
    TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, config.request_timeout)
}

fn log_requests(router: Router) -> Router {
    router
        .layer(DefaultBodyLimit::disable())
        .layer(axum::middleware::from_fn(log_request))
}

pub async fn run() -> Result<()> {
    init_logging()?;
    let config = Config::from_env()?;
    let buffer = Buffer::new(&config)?;
    let app = routes(&config, &buffer)?;
    #[cfg(unix)]
    let terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .context("failed to register the gateway shutdown signal")?;
    let listener = tokio::net::TcpListener::bind(config.bind_addr)
        .await
        .with_context(|| format!("failed to bind gateway to {}", config.bind_addr))?;
    let address = listener
        .local_addr()
        .context("failed to read gateway address")?;
    tracing::info!(%address, "gateway started");
    let start_check = Arc::clone(&buffer);
    tokio::spawn(async move { start_check.ledger().warn_unless_ready().await });
    let served = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal(
            #[cfg(unix)]
            terminate,
        ))
        .await
        .context("gateway server failed");
    buffer.shut_down().await;
    served
}

async fn health(request: Request) -> Response {
    if request.method() != Method::GET {
        return ([(ALLOW, "GET")], Reason::MethodNotAllowed).into_response();
    }

    // Read the bounded body so the size limit also applies to chunked requests.
    match Bytes::from_request(request, &()).await {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => Reason::for_unreadable_body(error.status()).into_response(),
    }
}

async fn log_request(mut request: Request, next: Next) -> Response {
    let Some(request_id) = MakeRequestUuid.make_request_id(&request) else {
        return Reason::InternalError.into_response();
    };
    let header = request_id.header_value().clone();
    request.headers_mut().insert("x-request-id", header.clone());
    request.extensions_mut().insert(request_id);
    let route = request.extensions().get::<MatchedPath>().cloned();
    // At the highest level, so that no log filter drops the ID from a line it keeps.
    let span = tracing::error_span!("request", request_id = header.to_str().unwrap_or_default());
    let started = Instant::now();
    async {
        let mut response = next.run(request).await;
        if !response.status().is_success()
            && response.extensions().get::<Reason>().is_none()
            && let Some(reason) = Reason::for_status(response.status())
        {
            reason.mark(&mut response);
        }
        let route = route.as_ref().map(MatchedPath::as_str);
        let answered_probe = response.status().is_success()
            && route.is_some_and(|route| PROBE_ROUTES.contains(&route));
        if !answered_probe {
            log_completed(route, &response, started.elapsed());
        }
        response.headers_mut().insert("x-request-id", header);
        response
    }
    .instrument(span)
    .await
}

fn log_completed(route: Option<&str>, response: &Response, elapsed: Duration) {
    macro_rules! completed {
        ($level:expr) => {
            tracing::event!(
                $level,
                route,
                status = response.status().as_u16(),
                duration_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
                reason = response
                    .extensions()
                    .get::<Reason>()
                    .map(|reason| reason.code()),
                "request completed"
            )
        };
    }
    match response.status().as_u16() {
        ..500 => completed!(tracing::Level::INFO),
        502..=504 => completed!(tracing::Level::WARN),
        _ => completed!(tracing::Level::ERROR),
    }
}

/// Starts logging, with the default filter when `GATEWAY_LOG` is invalid so that the caller can log the error.
fn init_logging() -> Result<()> {
    let (filter, result) = match log_filter() {
        Ok(filter) => (filter, Ok(())),
        Err(error) => (EnvFilter::new(DEFAULT_LOG), Err(error)),
    };
    tracing_subscriber::fmt()
        .json()
        .flatten_event(true)
        .with_current_span(true)
        .with_span_list(false)
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
    result
}

fn log_filter() -> Result<EnvFilter> {
    let directive = optional("GATEWAY_LOG")?.unwrap_or_else(|| DEFAULT_LOG.to_owned());
    EnvFilter::try_new(directive)
        .context("GATEWAY_LOG must be a tracing filter directive, for example info")
}

async fn shutdown_signal(#[cfg(unix)] mut terminate: tokio::signal::unix::Signal) {
    #[cfg(unix)]
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = terminate.recv() => {}
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("gateway shutting down");
}

fn required(name: &str) -> Result<String> {
    optional(name)?.with_context(|| format!("{name} must be set and non-empty"))
}

fn optional(name: &str) -> Result<Option<String>> {
    match env::var(name) {
        Ok(value) => Ok(Some(value).filter(|value| !value.trim().is_empty())),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => bail!("{name} must be valid UTF-8"),
    }
}

fn positive(name: &str, default: usize) -> Result<usize> {
    let Some(value) = optional(name)? else {
        return Ok(default);
    };
    let parsed = value
        .parse::<usize>()
        .with_context(|| format!("{name} must be a positive integer"))?;
    if parsed == 0 {
        bail!("{name} must be a positive integer");
    }
    Ok(parsed)
}

fn integer(name: &str, default: usize, allowed: RangeInclusive<usize>) -> Result<usize> {
    let Some(value) = optional(name)? else {
        return Ok(default);
    };
    value
        .parse()
        .ok()
        .filter(|parsed| allowed.contains(parsed))
        .with_context(|| {
            format!(
                "{name} must be an integer from {} to {}",
                allowed.start(),
                allowed.end()
            )
        })
}

fn parse_ledger_url(value: &str) -> Result<reqwest::Url> {
    const INVALID_URL: &str =
        "GATEWAY_LEDGER_URL must be an absolute HTTP or HTTPS URL without user information";
    let uri = value.parse::<axum::http::Uri>().context(INVALID_URL)?;
    let authority = uri.authority().context(INVALID_URL)?;
    let host = authority.host();
    if !matches!(uri.scheme_str(), Some("http" | "https"))
        || authority.as_str().contains('@')
        || host.is_empty()
        || (authority.as_str() != host && authority.port_u16().is_none())
    {
        bail!(INVALID_URL);
    }
    reqwest::Url::parse(value).map_err(|_| anyhow::anyhow!(INVALID_URL))
}

#[cfg(test)]
mod tests {
    //! @verifies REQ-0022

    use std::{
        io::{self, Write},
        sync::{Arc, Mutex},
    };

    use super::*;

    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl Write for Captured {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            self.0
                .lock()
                .map_err(|_| io::Error::other("poisoned"))?
                .write(buffer)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn completed_line(response: &Response) -> serde_json::Value {
        let captured = Captured::default();
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .flatten_event(true)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            log_completed(Some("/route"), response, Duration::from_millis(7));
        });
        let bytes = captured.0.lock().unwrap().clone();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[test]
    fn closes_a_request_at_the_level_of_its_status() {
        for (status, level) in [
            (200, "INFO"),
            (400, "INFO"),
            (401, "INFO"),
            (429, "INFO"),
            (499, "INFO"),
            (500, "ERROR"),
            (501, "ERROR"),
            (502, "WARN"),
            (503, "WARN"),
            (504, "WARN"),
            (505, "ERROR"),
        ] {
            let response = StatusCode::from_u16(status).unwrap().into_response();
            let line = completed_line(&response);
            assert_eq!(line["level"], level, "{status}");
            assert_eq!(line["status"], status);
            assert_eq!(line["route"], "/route");
            assert_eq!(line["duration_ms"], 7);
            assert_eq!(line["message"], "request completed");
        }
    }

    #[test]
    fn closes_a_request_with_the_reason_of_the_response() {
        let line = completed_line(&Reason::InternalError.into_response());
        assert_eq!(line["level"], "ERROR");
        assert_eq!(line["reason"], "internal_error");
        assert!(
            completed_line(&StatusCode::OK.into_response())
                .get("reason")
                .is_none()
        );
        assert_eq!(
            completed_line(&Reason::ApiKeyUnknown.into_response())["reason"],
            "api_key_unknown"
        );
    }
}
