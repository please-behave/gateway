pub mod http;

use std::{ffi::OsStr, process::Command};

pub const VARIABLES: [&str; 18] = [
    "GATEWAY_API_KEYS",
    "GATEWAY_BIND_ADDR",
    "GATEWAY_BUFFER_DIRECTORY",
    "GATEWAY_BUFFER_MAX_AGE_SECONDS",
    "GATEWAY_BUFFER_MAX_BYTES",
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
