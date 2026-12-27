//! @verifies REQ-0034

use std::{fs, path::Path};

use serde::{Deserialize, Serialize};

use super::{Number, Optional, Required, Text, published};

#[derive(Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Published {
    name: String,
    required: bool,
    default: Option<String>,
    secret: bool,
}

#[derive(Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Document {
    format: u32,
    settings: Vec<Published>,
}

impl Published {
    fn new(name: &str, required: bool, default: Option<String>) -> Self {
        Self {
            name: name.to_owned(),
            required,
            default,
            secret: false,
        }
    }
}

impl From<&Required> for Published {
    fn from(setting: &Required) -> Self {
        Self::new(setting.0, true, None)
    }
}

impl From<&Optional> for Published {
    fn from(setting: &Optional) -> Self {
        Self::new(setting.0, false, None)
    }
}

impl From<&Text> for Published {
    fn from(setting: &Text) -> Self {
        Self::new(setting.name, false, Some(setting.default.to_owned()))
    }
}

impl From<&Number> for Published {
    fn from(setting: &Number) -> Self {
        Self::new(setting.name, false, Some(setting.default.to_string()))
    }
}

#[test]
fn the_published_list_matches_the_settings_in_the_code() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("why/contracts/settings.json");
    let document: Document = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    let mut settings = published();
    settings.sort_by(|left, right| left.name.cmp(&right.name));
    let expected = Document {
        format: 1,
        settings,
    };
    assert_eq!(
        document,
        expected,
        "why/contracts/settings.json must read:\n{}",
        serde_json::to_string_pretty(&expected).unwrap()
    );
}

#[test]
fn only_the_settings_module_reads_the_environment() {
    let sources = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut directories = vec![sources];
    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                directories.push(path);
                continue;
            }
            if path.file_name().unwrap() != "settings.rs" {
                let source = fs::read_to_string(&path).unwrap();
                assert!(
                    !source.contains("env::var") && !source.contains("env::{"),
                    "{} reads the environment, declare the variable in src/settings.rs",
                    path.display()
                );
            }
        }
    }
}
