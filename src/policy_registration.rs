use std::{cmp::Ordering, collections::HashSet};

use anyhow::{Context, Result, anyhow};
use jsonschema::{Registry, Validator};
use serde_json::{Value, json};

use crate::{
    reason::Reason,
    registration::{RegistrationReceipt, StrictJson, encode_envelope, valid_repository},
    settings,
};

pub(crate) const PATH: &str = "/v1/policy-registrations";
const SCHEMA_BASE: &str = "https://gateway.invalid/ingest/";

#[derive(Clone, Debug)]
pub(crate) struct PolicyLimits {
    pub(crate) policies: usize,
    pub(crate) classes: usize,
    pub(crate) assignments: usize,
    pub(crate) stages: usize,
    pub(crate) repositories: usize,
    pub(crate) waivers: usize,
}

impl Default for PolicyLimits {
    fn default() -> Self {
        Self {
            policies: settings::POLICY_MAX_POLICIES.default,
            classes: settings::POLICY_MAX_CLASSES.default,
            assignments: settings::POLICY_MAX_ASSIGNMENTS.default,
            stages: settings::POLICY_MAX_STAGES.default,
            repositories: settings::POLICY_MAX_REPOSITORIES.default,
            waivers: settings::POLICY_MAX_WAIVERS.default,
        }
    }
}

impl PolicyLimits {
    pub(crate) fn from_env() -> Result<Self> {
        Ok(Self {
            policies: settings::POLICY_MAX_POLICIES.positive()?,
            classes: settings::POLICY_MAX_CLASSES.positive()?,
            assignments: settings::POLICY_MAX_ASSIGNMENTS.positive()?,
            stages: settings::POLICY_MAX_STAGES.positive()?,
            repositories: settings::POLICY_MAX_REPOSITORIES.positive()?,
            waivers: settings::POLICY_MAX_WAIVERS.positive()?,
        })
    }
}

pub(crate) fn validator() -> Result<Validator> {
    let schemas = [
        (
            "policy-registration.schema.json",
            include_str!("../why/contracts/ingest/policy-registration.schema.json"),
        ),
        (
            "policy-document.schema.json",
            include_str!("../why/contracts/ingest/policy-document.schema.json"),
        ),
        (
            "rule-set-registration.schema.json",
            include_str!("../why/contracts/ingest/rule-set-registration.schema.json"),
        ),
    ];
    let mut registry = Registry::new();
    for (name, schema) in schemas {
        let schema: Value =
            serde_json::from_str(schema).context("bundled policy schema is JSON")?;
        registry = registry.add(format!("{SCHEMA_BASE}{name}"), schema)?;
    }
    let registry = registry.prepare()?;
    jsonschema::options()
        .with_registry(&registry)
        .should_validate_formats(true)
        .build(&json!({"$ref": format!("{SCHEMA_BASE}policy-registration.schema.json")}))
        .map_err(|error| anyhow!("bundled policy schema is invalid: {error}"))
}

pub(crate) fn envelope(
    body: &[u8],
    validator: &Validator,
    limits: &PolicyLimits,
    sender: &str,
    branch_ref: &str,
) -> Result<(Vec<u8>, RegistrationReceipt), Reason> {
    let StrictJson(mut request) = serde_json::from_slice(body).map_err(|_| Reason::InvalidJson)?;
    if !validator.is_valid(&request) {
        return Err(Reason::InvalidDocument);
    }
    let policies = request["policies"]
        .as_array()
        .ok_or(Reason::InvalidDocument)?;
    if policies.len() > limits.policies
        || !policies.iter().all(|policy| {
            valid_repository(&policy["source"]) && valid_policy(policy, limits).is_some()
        })
    {
        return Err(Reason::InvalidDocument);
    }
    if policies
        .iter()
        .any(|policy| policy["source"].as_str() != Some(sender))
    {
        return Err(Reason::SourceMismatch);
    }
    let receipt = RegistrationReceipt::Policies(policies.len());
    let fields = request.as_object_mut().ok_or(Reason::InvalidDocument)?;
    fields.insert("sender".into(), sender.into());
    fields.insert("ref".into(), branch_ref.into());
    Ok((encode_envelope(&request)?, receipt))
}

fn valid_policy(policy: &Value, limits: &PolicyLimits) -> Option<()> {
    let document = &policy["document"];
    let classes = document["classes"].as_object()?;
    let assignments = document["assignments"].as_array()?;
    if declared_version(policy) != declared_version(document)
        || classes.len() > limits.classes
        || assignments.len() > limits.assignments
        || classes.values().any(|class| {
            class["repositories"]
                .as_array()
                .is_some_and(|repositories| {
                    repositories.len() > limits.repositories
                        || !repositories.iter().all(valid_repository)
                })
        })
    {
        return None;
    }

    let mut stages_remaining = limits.stages;
    for assignment in assignments {
        if !valid_repository(&assignment["rule_set"]["source"])
            || !assignment["classes"].as_array()?.iter().all(|class| {
                class
                    .as_str()
                    .is_some_and(|name| classes.contains_key(name))
            })
        {
            return None;
        }
        let stages = assignment["stages"].as_array()?;
        stages_remaining = stages_remaining.checked_sub(stages.len())?;
        if !valid_stages(stages) {
            return None;
        }
    }
    valid_waivers(document, limits.waivers)
}

fn valid_waivers(document: &Value, limit: usize) -> Option<()> {
    let Some(waivers) = document.get("waivers") else {
        return Some(());
    };
    let waivers = waivers.as_array()?;
    let mut identities = HashSet::new();
    let valid = waivers.len() <= limit
        && waivers.iter().all(|waiver| {
            valid_repository(&waiver["repository"])
                && valid_repository(&waiver["rule_set"]["source"])
                && identities.insert((
                    waiver["repository"].as_str(),
                    waiver["rule_set"]["source"].as_str(),
                    waiver["rule_set"]["path"].as_str(),
                    waiver["rule_set"]["id"].as_str(),
                ))
        });
    valid.then_some(())
}

fn valid_stages(stages: &[Value]) -> bool {
    let mut ordered: Vec<_> = stages.iter().collect();
    ordered.sort_unstable_by_key(|stage| stage["date"].as_str());
    ordered.windows(2).all(|pair| {
        pair[0]["date"].as_str() < pair[1]["date"].as_str()
            && compare_versions(&pair[0]["minimum_version"], &pair[1]["minimum_version"])
                .is_some_and(|order| order != Ordering::Greater)
    })
}

fn declared_version(value: &Value) -> Option<[&str; 3]> {
    value["version"].as_str().map(version_parts)
}

fn version_parts(version: &str) -> [&str; 3] {
    let mut parts = version.split('.');
    std::array::from_fn(|_| parts.next().unwrap_or("0"))
}

fn compare_versions(left: &Value, right: &Value) -> Option<Ordering> {
    Some(
        version_parts(left.as_str()?)
            .map(|part| (part.len(), part))
            .cmp(&version_parts(right.as_str()?).map(|part| (part.len(), part))),
    )
}
