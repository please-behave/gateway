use std::{
    collections::VecDeque,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use anyhow::Result;
use axum::{
    http::StatusCode,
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
    time::{FormatTime, SystemTime},
};

use crate::{
    Config, integer,
    ledger::{Answer, Ledger, Repetition, ReportReceipt},
    reason::{Loss, Reason},
};

const DEFAULT_MAX_BYTES: usize = 64 * 1024 * 1024;
const DEFAULT_MAX_AGE_SECONDS: usize = 3600;
const LONGEST_MAX_AGE_SECONDS: usize = 43_200;
/// Senders wait as long as the default request timeout, so a silent ledger must fail before that.
const FIRST_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(10);
const FIRST_PAUSE: Duration = Duration::from_millis(500);
const LONGEST_PAUSE: Duration = Duration::from_secs(30);
const FAILURES_BEFORE_OTHERS: usize = 3;
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug)]
pub(crate) struct BufferLimits {
    max_bytes: usize,
    max_age: Duration,
}

impl Default for BufferLimits {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_BYTES,
            max_age: Duration::from_secs(DEFAULT_MAX_AGE_SECONDS as u64),
        }
    }
}

impl BufferLimits {
    pub(crate) fn from_env() -> Result<Self> {
        let max_age = integer(
            "GATEWAY_BUFFER_MAX_AGE_SECONDS",
            DEFAULT_MAX_AGE_SECONDS,
            1..=LONGEST_MAX_AGE_SECONDS,
        )?;
        Ok(Self {
            max_bytes: integer(
                "GATEWAY_BUFFER_MAX_BYTES",
                DEFAULT_MAX_BYTES,
                0..=usize::MAX,
            )?,
            max_age: Duration::from_secs(max_age as u64),
        })
    }
}

/// A validated report in the form the ledger receives, also when it is repeated.
pub(crate) struct Delivery {
    receipt: ReportReceipt,
    body: Vec<u8>,
    request_id: RequestId,
    received: Instant,
    span: Span,
}

impl Delivery {
    /// The ID of the request also identifies the delivery to the ledger.
    pub(crate) fn new(
        receipt: ReportReceipt,
        mut envelope: Value,
        request_id: RequestId,
    ) -> Result<Self, Reason> {
        let mut received_at = String::new();
        SystemTime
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
            received: Instant::now(),
            span: Span::current(),
        })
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

/// Bridges short outages of the ledger in the memory of this instance.
pub(crate) struct Buffer {
    ledger: Ledger,
    limits: BufferLimits,
    request_timeout: Duration,
    state: Mutex<State>,
}

impl Buffer {
    pub(crate) fn new(config: &Config) -> Result<Arc<Self>> {
        Ok(Arc::new(Self {
            ledger: Ledger::new(config)?,
            limits: config.ingest.buffer_limits.clone(),
            request_timeout: config.request_timeout,
            state: Mutex::default(),
        }))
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
        if let Some(response) = self.join(&delivery) {
            return response;
        }
        let enabled = self.limits.max_bytes > 0;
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
            Answer::Unavailable { reason, .. } if enabled => self.begin(delivery, reason),
            answer => answer.into_response(),
        }
    }

    fn join(&self, delivery: &Arc<Delivery>) -> Option<Response> {
        let mut state = self.state();
        (!state.kept.is_empty()).then(|| self.keep(&mut state, Arc::clone(delivery)))
    }

    fn begin(self: &Arc<Self>, delivery: Arc<Delivery>, reason: Reason) -> Response {
        let mut state = self.state();
        let response = self.keep(&mut state, delivery);
        if state.passing_on.is_none() && !state.kept.is_empty() {
            tracing::warn!(reason = reason.code(), "buffering began");
            state.passing_on = Some(tokio::spawn(Arc::clone(self).pass_on()));
        }
        response
    }

    fn keep(&self, state: &mut State, delivery: Arc<Delivery>) -> Response {
        if delivery.body.len() > self.limits.max_bytes.saturating_sub(state.bytes) {
            return Reason::LedgerUnreachable.into_response();
        }
        state.insert(delivery);
        StatusCode::ACCEPTED.into_response()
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
            .filter(|kept| kept.delivery.received.elapsed() >= self.limits.max_age)
            .map(|kept| Arc::clone(&kept.delivery))
            .collect();
        for delivery in expired {
            state.remove(&delivery);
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
        for kept in &state.kept {
            kept.delivery.lost(Loss::GatewayStopped);
        }
        state.end();
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
