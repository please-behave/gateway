use std::process::Output;

use serde_json::Value;

/// The start failed with one JSON error line that names the variable.
pub fn assert_failed_start(output: &Output, variable: &str) {
    let error = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{error}");
    let line: Value = serde_json::from_str(&error).expect("one JSON log line");
    assert_eq!(line["level"], "ERROR", "{error}");
    let message = line["message"].as_str().expect("message");
    assert!(message.contains(variable), "{error}");
}
