pub mod http;

use std::{
    ffi::OsStr,
    process::{Command, Output},
};

use serde_json::Value;

pub const VARIABLES: [&str; 15] = [
    "GATEWAY_API_KEYS",
    "GATEWAY_BIND_ADDR",
    "GATEWAY_GITHUB_OIDC_AUDIENCE",
    "GATEWAY_GITHUB_OIDC_REPOSITORIES",
    "GATEWAY_LEDGER_URL",
    "GATEWAY_LOG",
    "GATEWAY_MAX_BODY_BYTES",
    "GATEWAY_POLICY_MAX_ASSIGNMENTS",
    "GATEWAY_POLICY_MAX_CLASSES",
    "GATEWAY_POLICY_MAX_POLICIES",
    "GATEWAY_POLICY_MAX_REPOSITORIES",
    "GATEWAY_POLICY_MAX_STAGES",
    "GATEWAY_POLICY_MAX_WAIVERS",
    "GATEWAY_RATE_LIMIT_PER_MINUTE",
    "GATEWAY_REQUEST_TIMEOUT_MS",
];

pub fn command(program: impl AsRef<OsStr>) -> Command {
    let mut command = Command::new(program);
    for variable in VARIABLES {
        command.env_remove(variable);
    }
    command
}

/// The start failed with one JSON error line that names the variable.
pub fn assert_failed_start(output: &Output, variable: &str) {
    let error = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{error}");
    let line: Value = serde_json::from_str(&error).expect("one JSON log line");
    assert_eq!(line["level"], "ERROR", "{error}");
    let message = line["message"].as_str().expect("message");
    assert!(message.contains(variable), "{error}");
}
