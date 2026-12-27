//! Every environment variable the gateway reads, as published in `why/contracts/settings.json`.

use std::{env, ops::RangeInclusive};

use anyhow::{Context, Result, bail};

pub(crate) struct Required(&'static str);

pub(crate) struct Optional(&'static str);

pub(crate) struct Text {
    name: &'static str,
    pub(crate) default: &'static str,
}

pub(crate) struct Number {
    name: &'static str,
    pub(crate) default: usize,
}

/// Declares the settings and, for the test, their list, so that none can be left out of it.
/// The compiler reports a setting that nothing reads.
macro_rules! settings {
    ($($constant:ident: $kind:ty = $setting:expr;)*) => {
        $(pub(crate) const $constant: $kind = $setting;)*

        #[cfg(test)]
        fn published() -> Vec<tests::Published> {
            vec![$((&$constant).into()),*]
        }
    };
}

settings! {
    API_KEYS: Optional = Optional("GATEWAY_API_KEYS");
    BIND_ADDR: Text = Text { name: "GATEWAY_BIND_ADDR", default: "0.0.0.0:8080" };
    BUFFER_DIRECTORY: Optional = Optional("GATEWAY_BUFFER_DIRECTORY");
    BUFFER_MAX_AGE_SECONDS: Number = Number { name: "GATEWAY_BUFFER_MAX_AGE_SECONDS", default: 3600 };
    BUFFER_MAX_BYTES: Number = Number { name: "GATEWAY_BUFFER_MAX_BYTES", default: 64 * 1024 * 1024 };
    GITHUB_OIDC_AUDIENCE: Optional = Optional("GATEWAY_GITHUB_OIDC_AUDIENCE");
    GITHUB_OIDC_REPOSITORIES: Optional = Optional("GATEWAY_GITHUB_OIDC_REPOSITORIES");
    LEDGER_URL: Required = Required("GATEWAY_LEDGER_URL");
    LOG: Text = Text { name: "GATEWAY_LOG", default: "info" };
    MAX_BODY_BYTES: Number = Number { name: "GATEWAY_MAX_BODY_BYTES", default: 1_048_576 };
    POLICY_MAX_ASSIGNMENTS: Number = Number { name: "GATEWAY_POLICY_MAX_ASSIGNMENTS", default: 100 };
    POLICY_MAX_CLASSES: Number = Number { name: "GATEWAY_POLICY_MAX_CLASSES", default: 100 };
    POLICY_MAX_POLICIES: Number = Number { name: "GATEWAY_POLICY_MAX_POLICIES", default: 100 };
    POLICY_MAX_REPOSITORIES: Number = Number { name: "GATEWAY_POLICY_MAX_REPOSITORIES", default: 256 };
    POLICY_MAX_STAGES: Number = Number { name: "GATEWAY_POLICY_MAX_STAGES", default: 256 };
    POLICY_MAX_WAIVERS: Number = Number { name: "GATEWAY_POLICY_MAX_WAIVERS", default: 256 };
    RATE_LIMIT_PER_MINUTE: Number = Number { name: "GATEWAY_RATE_LIMIT_PER_MINUTE", default: 60 };
    REQUEST_TIMEOUT_MS: Number = Number { name: "GATEWAY_REQUEST_TIMEOUT_MS", default: 30_000 };
}

impl Required {
    pub(crate) fn read(&self) -> Result<String> {
        variable(self.0)?.with_context(|| format!("{} must be set and non-empty", self.0))
    }
}

impl Optional {
    pub(crate) fn read(&self) -> Result<Option<String>> {
        variable(self.0)
    }
}

impl Text {
    pub(crate) fn read(&self) -> Result<String> {
        Ok(variable(self.name)?.unwrap_or_else(|| self.default.to_owned()))
    }
}

impl Number {
    pub(crate) fn positive(&self) -> Result<usize> {
        self.accepted(|parsed| parsed > 0)?
            .with_context(|| format!("{} must be a positive integer", self.name))
    }

    pub(crate) fn within(&self, allowed: &RangeInclusive<usize>) -> Result<usize> {
        self.accepted(|parsed| allowed.contains(&parsed))?
            .with_context(|| {
                format!(
                    "{} must be an integer from {} to {}",
                    self.name,
                    allowed.start(),
                    allowed.end()
                )
            })
    }

    fn accepted(&self, accept: impl Fn(usize) -> bool) -> Result<Option<usize>> {
        Ok(match variable(self.name)? {
            Some(value) => value.parse().ok().filter(|parsed| accept(*parsed)),
            None => Some(self.default),
        })
    }
}

fn variable(name: &str) -> Result<Option<String>> {
    match env::var(name) {
        Ok(value) => Ok(Some(value).filter(|value| !value.trim().is_empty())),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => bail!("{name} must be valid UTF-8"),
    }
}

#[cfg(test)]
#[path = "../tests/settings/mod.rs"]
mod tests;
