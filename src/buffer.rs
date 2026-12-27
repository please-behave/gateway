mod store;

use std::{
    collections::VecDeque,
    io,
    path::PathBuf,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result};
use axum::{
    http::{HeaderValue, StatusCode},
    response::{IntoResponse, Response},
};
use serde_json::Value;
use tokio::{
    task::JoinHandle,
    time::{Instant, sleep},
};
use tower_http::request_id::RequestId;
use tracing::{Instrument, Span};
use tracing_subscriber::fmt::{
    format::Writer,
    time::{FormatTime, SystemTime as Rfc3339},
};

use store::Store;

use crate::{
    Config,
    ledger::{Answer, Ledger, Repetition, ReportReceipt},
    reason::{Loss, Reason},
    settings::{BUFFER_DIRECTORY, BUFFER_MAX_AGE_SECONDS, BUFFER_MAX_BYTES},
};

const LONGEST_MAX_AGE_SECONDS: usize = 43_200;
/// Senders wait as long as the default request timeout, so a silent ledger must fail before that.
const FIRST_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(10);
const FIRST_PAUSE: Duration = Duration::from_millis(500);
const LONGEST_PAUSE: Duration = Duration::from_secs(30);
const FAILURES_BEFORE_OTHERS: usize = 3;
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
const UUID_LENGTH: usize = 36;

#[derive(Clone, Debug)]
pub(crate) struct BufferSettings {
    max_bytes: usize,
    max_age: Duration,
    directory: Option<PathBuf>,
}

impl Default for BufferSettings {
    fn default() -> Self {
        Self {
            max_bytes: BUFFER_MAX_BYTES.default,
            max_age: Duration::from_secs(BUFFER_MAX_AGE_SECONDS.default as u64),
            directory: None,
        }
    }
}

impl BufferSettings {
    pub(crate) fn from_env() -> Result<Self> {
        let max_age = BUFFER_MAX_AGE_SECONDS.within(&(1..=LONGEST_MAX_AGE_SECONDS))?;
        Ok(Self {
            max_bytes: BUFFER_MAX_BYTES.within(&(0..=usize::MAX))?,
            max_age: Duration::from_secs(max_age as u64),
            directory: BUFFER_DIRECTORY.read()?.map(PathBuf::from),
        })
    }
}

/// A validated report in the form the ledger receives, also when it is repeated.
pub(crate) struct Delivery {
    receipt: ReportReceipt,
    body: Vec<u8>,
    request_id: RequestId,
    received: SystemTime,
    span: Span,
    saved: AtomicBool,
}

impl Delivery {
    /// The ID of the request also identifies the delivery to the ledger.
    pub(crate) fn new(
        receipt: ReportReceipt,
        mut envelope: Value,
        request_id: RequestId,
    ) -> Result<Self, Reason> {
        let mut received_at = String::new();
        Rfc3339
            .format_time(&mut Writer::new(&mut received_at))
            .map_err(|_| Reason::InternalError)?;
        let delivery_id = request_id
            .header_value()
            .to_str()
            .map_err(|_| Reason::InternalError)?;
        envelope["received_at"] = received_at.into();
        envelope["delivery_id"] = delivery_id.into();
        Ok(Self {
            receipt,
            body: serde_json::to_vec(&envelope).map_err(|_| Reason::InternalError)?,
            request_id,
            received: SystemTime::now(),
            span: Span::current(),
            saved: AtomicBool::new(false),
        })
    }

    /// Everything that the body does not say, so that a file holds exactly what the ledger receives.
    fn file_name(&self) -> String {
        let received = self
            .received
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let id = self.request_id.header_value().to_str().unwrap_or_default();
        format!("{received:020}-{}-{id}.json", self.receipt.name())
    }

    fn from_file(name: &str, body: Vec<u8>) -> Option<Self> {
        let (received, rest) = name.strip_suffix(".json")?.split_once('-')?;
        let (receipt, id) = rest.split_at_checked(rest.len().checked_sub(UUID_LENGTH)?)?;
        Some(Self {
            receipt: ReportReceipt::named(receipt.strip_suffix('-')?)?,
            body,
            request_id: RequestId::new(HeaderValue::from_str(id).ok()?),
            received: UNIX_EPOCH + Duration::from_nanos(received.parse().ok()?),
            span: tracing::error_span!("request", request_id = id),
            saved: AtomicBool::new(true),
        })
    }

    fn age(&self) -> Duration {
        self.received.elapsed().unwrap_or_default()
    }

    fn lost(&self, loss: Loss) {
        self.span
            .in_scope(|| tracing::warn!(reason = loss.code(), "delivery lost"));
    }
}

struct Kept {
    delivery: Arc<Delivery>,
    failures: usize,
}

#[derive(Default)]
struct State {
    kept: VecDeque<Kept>,
    bytes: usize,
    passed_on: usize,
    passing_on: Option<JoinHandle<()>>,
}

impl State {
    /// Keeps the order of receipt also when an earlier delivery took longer to fail.
    fn insert(&mut self, delivery: Arc<Delivery>) {
        let position = self
            .kept
            .iter()
            .rposition(|kept| kept.delivery.received <= delivery.received)
            .map_or(0, |earlier| earlier + 1);
        self.bytes += delivery.body.len();
        self.kept.insert(
            position,
            Kept {
                delivery,
                failures: 0,
            },
        );
    }

    fn position(&self, delivery: &Arc<Delivery>) -> Option<usize> {
        self.kept
            .iter()
            .position(|kept| Arc::ptr_eq(&kept.delivery, delivery))
    }

    fn remove(&mut self, delivery: &Arc<Delivery>) {
        if self
            .position(delivery)
            .and_then(|position| self.kept.remove(position))
            .is_some()
        {
            self.bytes -= delivery.body.len();
        }
    }

    fn end(&mut self) {
        tracing::info!(passed_on = self.passed_on, "buffering ended");
        *self = Self::default();
    }
}

enum Attempt {
    Settled,
    Failed { failures: usize },
    NotReached,
}

/// Bridges short outages of the ledger in this instance, and beyond its end when it has a directory.
pub(crate) struct Buffer {
    ledger: Ledger,
    settings: BufferSettings,
    store: Option<Arc<Store>>,
    request_timeout: Duration,
    state: Mutex<State>,
}

impl Buffer {
    pub(crate) fn new(config: &Config) -> Result<Arc<Self>> {
        let settings = config.ingest.buffer.clone();
        let store = settings.directory.as_deref().map(Store::open).transpose()?;
        Ok(Arc::new(Self {
            ledger: Ledger::new(config)?,
            settings,
            store: store.map(Arc::new),
            request_timeout: config.request_timeout,
            state: Mutex::default(),
        }))
    }

    /// Continues with what an earlier process left in the directory.
    pub(crate) fn restore(self: &Arc<Self>) -> Result<()> {
        let Some(store) = &self.store else {
            return Ok(());
        };
        let files = store
            .read()
            .context("cannot read the directory in GATEWAY_BUFFER_DIRECTORY")?;
        let mut state = self.state();
        for (name, body) in files {
            if let Some(delivery) = Delivery::from_file(&name, body) {
                state.insert(Arc::new(delivery));
            } else {
                tracing::warn!(file = name, "file in the buffer directory ignored");
            }
        }
        if !state.kept.is_empty() {
            tracing::info!(
                deliveries = state.kept.len(),
                "buffered deliveries restored"
            );
            state.passing_on = Some(tokio::spawn(Arc::clone(self).pass_on()));
        }
        Ok(())
    }

    pub(crate) fn ledger(&self) -> &Ledger {
        &self.ledger
    }

    pub(crate) async fn deliver(
        self: &Arc<Self>,
        delivery: Delivery,
        deadline: Instant,
    ) -> Response {
        let delivery = Arc::new(delivery);
        if !self.state().kept.is_empty() {
            return self.keep(delivery, Reason::LedgerUnreachable).await;
        }
        let enabled = self.settings.max_bytes > 0;
        let deadline = if enabled {
            deadline.min(Instant::now() + FIRST_ATTEMPT_TIMEOUT)
        } else {
            deadline
        };
        let answer = self
            .ledger
            .deliver(
                delivery.receipt,
                delivery.body.clone(),
                deadline,
                &delivery.request_id,
            )
            .await;
        match answer {
            Answer::Unavailable { reason, .. } if enabled => self.keep(delivery, reason).await,
            answer => answer.into_response(),
        }
    }

    async fn keep(self: &Arc<Self>, delivery: Arc<Delivery>, reason: Reason) -> Response {
        if !self.fits(&self.state(), &delivery) {
            return Reason::LedgerUnreachable.into_response();
        }
        self.save(&delivery).await;
        let mut state = self.state();
        if !self.fits(&state, &delivery) {
            self.discard(&delivery);
            return Reason::LedgerUnreachable.into_response();
        }
        state.insert(delivery);
        if state.passing_on.is_none() {
            tracing::warn!(reason = reason.code(), "buffering began");
            state.passing_on = Some(tokio::spawn(Arc::clone(self).pass_on()));
        }
        StatusCode::ACCEPTED.into_response()
    }

    fn fits(&self, state: &State, delivery: &Delivery) -> bool {
        delivery.body.len() <= self.settings.max_bytes.saturating_sub(state.bytes)
    }

    /// Memory alone bridges the outage too, so a failing disk refuses nothing.
    async fn save(&self, delivery: &Arc<Delivery>) {
        let Some(store) = self.store.clone() else {
            return;
        };
        let written = {
            let delivery = Arc::clone(delivery);
            tokio::task::spawn_blocking(move || store.write(&delivery.file_name(), &delivery.body))
                .await
                .unwrap_or_else(|error| Err(io::Error::other(error)))
        };
        match written {
            Ok(()) => delivery.saved.store(true, Ordering::Relaxed),
            Err(error) => {
                tracing::error!(%error, "delivery not written, it is held in memory only");
            }
        }
    }

    fn discard(&self, delivery: &Delivery) {
        if let Some(store) = &self.store
            && delivery.saved.load(Ordering::Relaxed)
            && let Err(error) = store.remove(&delivery.file_name())
        {
            delivery.span.in_scope(
                || tracing::warn!(%error, "delivered file not removed, the next start repeats it"),
            );
        }
    }

    async fn pass_on(self: Arc<Self>) {
        let mut pause = FIRST_PAUSE;
        let mut others_tried = 0;
        loop {
            sleep(pause).await;
            pause = (pause * 2).min(LONGEST_PAUSE);
            while self.settle_one(&mut others_tried).await {
                pause = FIRST_PAUSE;
                others_tried = 0;
            }
            let mut state = self.state();
            if state.kept.is_empty() {
                state.end();
                return;
            }
        }
    }

    /// Settles the first delivery. When that one keeps failing, it tries another one per call and
    /// moves the first one behind the others as soon as the ledger settles one of them.
    async fn settle_one(&self, others_tried: &mut usize) -> bool {
        self.expire();
        let Some(first) = self.kept_at(0) else {
            return false;
        };
        match self.attempt(&first, self.request_timeout).await {
            Attempt::Settled => return true,
            Attempt::Failed { failures } if failures >= FAILURES_BEFORE_OTHERS => {}
            Attempt::Failed { .. } | Attempt::NotReached => return false,
        }
        *others_tried += 1;
        let Some(other) = self.kept_at(*others_tried) else {
            *others_tried = 0;
            return false;
        };
        let settled = matches!(
            self.attempt(&other, self.request_timeout).await,
            Attempt::Settled
        );
        if settled {
            self.move_behind_others(&first);
        }
        settled
    }

    async fn attempt(&self, delivery: &Arc<Delivery>, timeout: Duration) -> Attempt {
        let answer = self
            .ledger
            .deliver(
                Repetition(delivery.receipt),
                delivery.body.clone(),
                Instant::now() + timeout,
                &delivery.request_id,
            )
            .instrument(delivery.span.clone())
            .await;
        let mut state = self.state();
        match answer {
            Answer::Final(response) => {
                state.remove(delivery);
                self.discard(delivery);
                if response.status().is_success() {
                    state.passed_on += 1;
                } else {
                    delivery.lost(Loss::Refused);
                }
                Attempt::Settled
            }
            Answer::Unavailable { reached: false, .. } => Attempt::NotReached,
            Answer::Unavailable { reached: true, .. } => {
                let failures = state
                    .position(delivery)
                    .and_then(|position| state.kept.get_mut(position))
                    .map_or(0, |kept| {
                        kept.failures += 1;
                        kept.failures
                    });
                Attempt::Failed { failures }
            }
        }
    }

    fn expire(&self) {
        let mut state = self.state();
        let expired: Vec<_> = state
            .kept
            .iter()
            .filter(|kept| kept.delivery.age() >= self.settings.max_age)
            .map(|kept| Arc::clone(&kept.delivery))
            .collect();
        for delivery in expired {
            state.remove(&delivery);
            self.discard(&delivery);
            delivery.lost(Loss::Expired);
        }
    }

    fn kept_at(&self, position: usize) -> Option<Arc<Delivery>> {
        self.state()
            .kept
            .get(position)
            .map(|kept| Arc::clone(&kept.delivery))
    }

    fn move_behind_others(&self, delivery: &Arc<Delivery>) {
        let mut state = self.state();
        if let Some(position) = state.position(delivery)
            && let Some(kept) = state.kept.remove(position)
        {
            state.kept.push_back(kept);
        }
    }

    /// Tries once to pass on every kept delivery before the process ends.
    pub(crate) async fn shut_down(&self) {
        let passing_on = self.state().passing_on.take();
        let Some(passing_on) = passing_on else {
            return;
        };
        passing_on.abort();
        let _ = passing_on.await;

        let deadline = Instant::now() + SHUTDOWN_TIMEOUT;
        let kept: Vec<_> = self
            .state()
            .kept
            .iter()
            .map(|kept| Arc::clone(&kept.delivery))
            .collect();
        for delivery in &kept {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero()
                || matches!(self.attempt(delivery, remaining).await, Attempt::NotReached)
            {
                break;
            }
        }
        let mut state = self.state();
        let (saved, unsaved): (Vec<_>, Vec<_>) = state
            .kept
            .iter()
            .partition(|kept| kept.delivery.saved.load(Ordering::Relaxed));
        for kept in unsaved {
            kept.delivery.lost(Loss::GatewayStopped);
        }
        if !saved.is_empty() {
            tracing::info!(
                deliveries = saved.len(),
                "buffered deliveries wait for the next start"
            );
        }
        state.end();
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
