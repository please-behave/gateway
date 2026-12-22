use std::{collections::BTreeSet, fmt};

use anyhow::{Context, Result, anyhow};
use axum::{
    Json,
    http::{StatusCode, uri::Authority},
    response::{IntoResponse, Response},
};
use serde::{
    Deserialize, Deserializer,
    de::{Error, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Map, Value};

use crate::{
    ledger::{MAX_LEDGER_BODY_BYTES, Receipt},
    reason::Reason,
};

#[derive(Clone, Copy)]
pub(crate) enum RegistrationKind {
    Rules,
    RuleSets,
    Targets,
}

impl RegistrationKind {
    pub(crate) fn path(self) -> &'static str {
        match self {
            Self::Rules => "/v1/rule-registrations",
            Self::RuleSets => "/v1/rule-set-registrations",
            Self::Targets => "/v1/target-registrations",
        }
    }

    pub(crate) fn validator(self) -> Result<jsonschema::Validator> {
        let bytes: &[u8] = match self {
            Self::Rules => include_bytes!("../why/contracts/ingest/rule-registration.schema.json"),
            Self::RuleSets => {
                include_bytes!("../why/contracts/ingest/rule-set-registration.schema.json")
            }
            Self::Targets => {
                include_bytes!("../why/contracts/ingest/target-registration.schema.json")
            }
        };
        let schema =
            serde_json::from_slice(bytes).context("bundled registration schema is JSON")?;
        jsonschema::validator_for(&schema)
            .map_err(|error| anyhow!("bundled registration schema is invalid: {error}"))
    }

    pub(crate) fn envelope(
        self,
        body: &[u8],
        validator: &jsonschema::Validator,
        sender: &str,
        required_source: Option<&str>,
    ) -> Result<(Vec<u8>, RegistrationReceipt), Reason> {
        let StrictJson(mut request) =
            serde_json::from_slice(body).map_err(|_| Reason::InvalidJson)?;
        if !validator.is_valid(&request) {
            return Err(Reason::InvalidDocument);
        }

        let items = match self {
            Self::Rules => &request["rules"],
            Self::RuleSets => &request["sets"],
            Self::Targets => &request["targets"],
        }
        .as_array()
        .ok_or(Reason::InvalidDocument)?;
        let has_source = !matches!(self, Self::Targets);
        if has_source && !items.iter().all(valid_source) {
            return Err(Reason::InvalidDocument);
        }
        let receipt = match self {
            Self::Rules => RegistrationReceipt::Rules(items.len()),
            Self::RuleSets => {
                let mut member_counts = Vec::with_capacity(items.len());
                for set in items {
                    let members = set["members"].as_array().ok_or(Reason::InvalidDocument)?;
                    if !members.iter().all(valid_source) {
                        return Err(Reason::InvalidDocument);
                    }
                    member_counts.push(members.len());
                }
                RegistrationReceipt::RuleSets(member_counts)
            }
            Self::Targets => RegistrationReceipt::Targets(
                items
                    .iter()
                    .map(|target| target["name"].as_str().map(str::to_owned))
                    .collect::<Option<_>>()
                    .ok_or(Reason::InvalidDocument)?,
            ),
        };

        if has_source
            && let Some(source) = required_source
            && items
                .iter()
                .any(|item| item["source"].as_str() != Some(source))
        {
            return Err(Reason::SourceMismatch);
        }
        request
            .as_object_mut()
            .ok_or(Reason::InvalidDocument)?
            .insert("sender".into(), sender.into());

        Ok((encode_envelope(&request)?, receipt))
    }
}

fn valid_source(item: &Value) -> bool {
    valid_repository(&item["source"])
}

pub(crate) fn valid_repository(source: &Value) -> bool {
    source
        .as_str()
        .and_then(|source| source.split_once('/'))
        .is_some_and(|(host, _)| {
            host.parse::<Authority>()
                .is_ok_and(|authority| authority.host() == host)
        })
}

pub(crate) fn encode_envelope(request: &Value) -> Result<Vec<u8>, Reason> {
    let body = serde_json::to_vec(request).map_err(|_| Reason::InternalError)?;
    if body.len() > MAX_LEDGER_BODY_BYTES {
        return Err(Reason::BodyTooLarge);
    }
    Ok(body)
}

pub(crate) enum RegistrationReceipt {
    Rules(usize),
    RuleSets(Vec<usize>),
    Targets(Vec<String>),
    Policies(usize),
}

impl Receipt for RegistrationReceipt {
    const INVALID_MESSAGE: &'static str = "invalid ledger registration receipt";

    fn path(&self) -> &'static str {
        match self {
            Self::Rules(_) => RegistrationKind::Rules.path(),
            Self::RuleSets(_) => RegistrationKind::RuleSets.path(),
            Self::Targets(_) => RegistrationKind::Targets.path(),
            Self::Policies(_) => crate::policy_registration::PATH,
        }
    }

    fn max_bytes(&self) -> usize {
        match self {
            Self::Rules(_) | Self::Targets(_) => 16 * 1024,
            Self::RuleSets(_) | Self::Policies(_) => MAX_LEDGER_BODY_BYTES,
        }
    }

    fn accepts_status(&self, status: StatusCode) -> bool {
        status == StatusCode::OK
    }

    fn decode(self, status: StatusCode, body: &[u8]) -> Option<Response> {
        let StrictJson(receipt) = serde_json::from_slice(body).ok()?;
        let envelope = receipt.as_object().filter(|object| object.len() == 1)?;
        let outcomes = envelope.get("outcomes")?.as_array()?;
        let valid = match self {
            Self::Rules(count) => outcomes.len() == count && outcomes.iter().all(valid_outcome),
            Self::Policies(count) => {
                outcomes.len() == count
                    && outcomes
                        .iter()
                        .all(|outcome| valid_outcome(outcome) && outcome["outcome"] != "conflict")
            }
            Self::RuleSets(member_counts) => {
                outcomes.len() == member_counts.len()
                    && outcomes.iter().zip(member_counts).all(|(outcome, count)| {
                        valid_outcome(outcome) || valid_member_failures(outcome, count)
                    })
            }
            Self::Targets(names) => {
                outcomes.len() == names.len()
                    && outcomes.iter().zip(names).all(|(outcome, name)| {
                        outcome.as_object().is_some_and(|object| object.len() == 2)
                            && outcome["name"].as_str() == Some(name.as_str())
                            && matches!(outcome["outcome"].as_str(), Some("created" | "unchanged"))
                    })
            }
        };
        valid.then(|| (status, Json(receipt)).into_response())
    }
}

fn valid_member_failures(value: &Value, count: usize) -> bool {
    let Some(outcome) = value.as_object().filter(|object| object.len() == 2) else {
        return false;
    };
    let Some(failures) = outcome.get("failures").and_then(Value::as_array) else {
        return false;
    };
    let mut seen = BTreeSet::new();
    outcome.get("outcome").and_then(Value::as_str) == Some("invalid_members")
        && !failures.is_empty()
        && failures.len() <= count
        && failures.iter().all(|failure| {
            failure.as_object().is_some_and(|object| object.len() == 2)
                && matches!(
                    failure["reason"].as_str(),
                    Some("unregistered" | "digest_mismatch")
                )
                && failure["member_index"]
                    .as_u64()
                    .is_some_and(|index| index < count as u64 && seen.insert(index))
        })
}

fn valid_outcome(value: &Value) -> bool {
    let Some(outcome) = value.as_object().filter(|object| object.len() == 2) else {
        return false;
    };
    matches!(
        outcome.get("outcome").and_then(Value::as_str),
        Some("created" | "unchanged" | "conflict")
    ) && outcome
        .get("digest")
        .and_then(Value::as_str)
        .and_then(|digest| digest.strip_prefix("v2:sha256:"))
        .is_some_and(|hex| {
            hex.len() == 64
                && hex
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        })
}

// The ledger's digest format requires unique keys even after newline normalization.
pub(crate) struct StrictJson(pub(crate) Value);

impl<'de> Deserialize<'de> for StrictJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(JsonVisitor)
    }
}

struct JsonVisitor;

impl<'de> Visitor<'de> for JsonVisitor {
    type Value = StrictJson;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON null, string, boolean, signed 64-bit integer, array or object")
    }

    fn visit_unit<E: Error>(self) -> Result<StrictJson, E> {
        Ok(StrictJson(Value::Null))
    }

    fn visit_str<E: Error>(self, value: &str) -> Result<StrictJson, E> {
        Ok(StrictJson(value.into()))
    }

    fn visit_bool<E: Error>(self, value: bool) -> Result<StrictJson, E> {
        Ok(StrictJson(value.into()))
    }

    fn visit_i64<E: Error>(self, value: i64) -> Result<StrictJson, E> {
        Ok(StrictJson(value.into()))
    }

    fn visit_u64<E: Error>(self, value: u64) -> Result<StrictJson, E> {
        Ok(StrictJson(value.into()))
    }

    fn visit_seq<S: SeqAccess<'de>>(self, mut input: S) -> Result<StrictJson, S::Error> {
        let mut values = Vec::new();
        while let Some(StrictJson(value)) = input.next_element()? {
            values.push(value);
        }
        Ok(StrictJson(values.into()))
    }

    fn visit_map<M: MapAccess<'de>>(self, mut input: M) -> Result<StrictJson, M::Error> {
        let mut values = Map::new();
        let mut normalized = BTreeSet::new();
        while let Some(key) = input.next_key::<String>()? {
            if !normalized.insert(key.replace("\r\n", "\n").replace('\r', "\n")) {
                return Err(M::Error::custom("duplicate JSON object key"));
            }
            let StrictJson(value) = input.next_value()?;
            values.insert(key, value);
        }
        Ok(StrictJson(values.into()))
    }
}
