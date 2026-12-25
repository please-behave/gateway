//! Where the gateway's ingest schemas intentionally differ from the ledger's. A location
//! names keywords and property names, following references.

use std::fmt;

use super::comparison::Difference;

/// Which side states the keyword. The value of the ledger is pinned because the ledger owns
/// the payload: any change of it needs another look at the difference.
#[derive(Clone, Copy)]
enum Stated {
    ByGateway,
    ByLedger(&'static str),
}

use Stated::{ByGateway, ByLedger};

pub(crate) struct Intended {
    schema: &'static str,
    location: &'static str,
    stated: Stated,
    reason: &'static str,
}

impl Intended {
    pub(crate) fn matches(&self, difference: &Difference) -> bool {
        let stated = match self.stated {
            ByGateway => difference.gateway.is_some() && difference.ledger.is_none(),
            ByLedger(value) => {
                difference.gateway.is_none() && difference.ledger.as_deref() == Some(value)
            }
        };
        stated && difference.schema == self.schema && difference.location == self.location
    }
}

impl fmt::Display for Intended {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} {} ({})",
            self.schema, self.location, self.reason
        )
    }
}

const fn differs(
    schema: &'static str,
    location: &'static str,
    stated: Stated,
    reason: &'static str,
) -> Intended {
    Intended {
        schema,
        location,
        stated,
        reason,
    }
}

pub(crate) fn all() -> impl Iterator<Item = Intended> {
    sender()
        .into_iter()
        .chain(envelope())
        .chain(attestation())
        .chain(rule_registration())
}

const SENDER: &str = "envelope: the gateway adds the authenticated sender";
const AUTH_METHOD: &str = "envelope: the gateway adds how the sender authenticated";
const POLICY_REF: &str = "envelope: the gateway adds the verified branch of a policy registration";

const DELIVERY: &str =
    "envelope: the gateway adds the time of receipt and the identity of the delivery";

const RECEIVED_AT: &str = r#"{"format":"date-time","pattern":"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-5][0-9](?:\\.[0-9]{1,6})?Z(?![\\s\\S])","type":"string"}"#;
const DELIVERY_ID: &str = r#"{"pattern":"^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}(?![\\s\\S])","type":"string"}"#;
const TEXT: &str = r#"{"minLength":1,"not":{"pattern":"\\u0000"},"type":"string"}"#;
const KEY: &str = r#"{"maxLength":256,"minLength":1,"not":{"pattern":"\\u0000"},"type":"string"}"#;
const METHODS: &str = r#"{"enum":["api_key","github_oidc"]}"#;

fn sender() -> Vec<Intended> {
    [
        ("attestation", r#"{"type":"string"}"#),
        ("commit-link", TEXT),
        ("deployment-fact", KEY),
        (
            "policy-registration",
            r#"{"$ref":{"not":{"pattern":"\\u0000"},"type":"string"},"maxLength":256,"not":{"pattern":"(\\.git|/)(?![\\s\\S])|[\\u0000-\\u001f\\u007f-\\u009f]"},"pattern":"^[^/@\\s]+/[^/\\\\\\u0000-\\u001f\\u007f]"}"#,
        ),
        ("push", TEXT),
        ("release-fact", TEXT),
        ("rule-registration", TEXT),
        ("rule-set-registration", TEXT),
        ("target-registration", KEY),
    ]
    .into_iter()
    .flat_map(|(schema, value)| {
        [
            differs(schema, "/properties/sender", ByLedger(value), SENDER),
            differs(schema, "/required/sender", ByLedger(r#""sender""#), SENDER),
        ]
    })
    .collect()
}

fn envelope() -> Vec<Intended> {
    let mut differences = vec![
        differs(
            "attestation",
            "/properties/auth_method",
            ByLedger(METHODS),
            AUTH_METHOD,
        ),
        differs(
            "attestation",
            "/properties/ci_run_url",
            ByLedger(
                r#"{"maxLength":2048,"minLength":1,"pattern":"^https://[^/?#\\s][^\\s]*$","type":"string"}"#,
            ),
            "envelope: the gateway adds the CI run of a verified token",
        ),
        differs(
            "policy-registration",
            "/properties/ref",
            ByLedger(
                r#"{"maxLength":255,"pattern":"^refs/heads/[^\\s]+(?![\\s\\S])","type":"string"}"#,
            ),
            POLICY_REF,
        ),
        differs(
            "policy-registration",
            "/required/ref",
            ByLedger(r#""ref""#),
            POLICY_REF,
        ),
    ];
    for schema in ["attestation", "commit-link", "push"] {
        differences.extend([
            differs(
                schema,
                "/properties/received_at",
                ByLedger(RECEIVED_AT),
                DELIVERY,
            ),
            differs(
                schema,
                "/properties/delivery_id",
                ByLedger(DELIVERY_ID),
                DELIVERY,
            ),
        ]);
    }
    for schema in ["deployment-fact", "release-fact"] {
        differences.extend([
            differs(
                schema,
                "/properties/auth_method",
                ByLedger(METHODS),
                AUTH_METHOD,
            ),
            differs(
                schema,
                "/required/auth_method",
                ByLedger(r#""auth_method""#),
                AUTH_METHOD,
            ),
        ]);
    }
    differences
}

fn attestation() -> Vec<Intended> {
    const BOUNDS: &str = "REQ-0007: the public contract bounds lengths and counts";
    [
        ("execution_points/maxItems", BOUNDS),
        ("execution_points/items/minLength", BOUNDS),
        ("execution_points/items/maxLength", BOUNDS),
        ("results/maxItems", BOUNDS),
        (
            "schema_version/maximum",
            "the ledger reads a signed 32-bit integer, which its schema leaves out",
        ),
        ("schema_version/minimum", "undecided"),
    ]
    .into_iter()
    .map(|(location, reason)| {
        let location = format!("/properties/attestation/properties/{location}");
        differs("attestation", location.leak(), ByGateway, reason)
    })
    .collect()
}

fn rule_registration() -> Vec<Intended> {
    const IDENTITY: &str = "REQ-0011: the public contract fixes the form of a rule identity";
    const KNOWLEDGE: &str = "REQ-0011: a rule needs the knowledge that the CLI defines, in bounds";
    [
        ("source/pattern", ByGateway, IDENTITY),
        ("source/allOf", ByGateway, IDENTITY),
        ("path/anyOf", ByGateway, IDENTITY),
        ("id/pattern", ByGateway, IDENTITY),
        ("name/maxLength", ByGateway, "the CLI limits a rule name to 80 characters"),
        ("description/maxLength", ByGateway, "undecided"),
        ("prompt/maxLength", ByGateway, "undecided"),
        ("knowledge/$ref", ByGateway, KNOWLEDGE),
        ("knowledge/required", ByGateway, KNOWLEDGE),
        ("knowledge/properties", ByGateway, KNOWLEDGE),
        ("knowledge/type", ByLedger(r#""object""#), KNOWLEDGE),
        (
            "knowledge/additionalProperties",
            ByLedger(
                r#"{"oneOf":[{"type":["string","boolean"]},{"items":{"oneOf":[{"type":["string","boolean"]},"recursion",{"additionalProperties":{"oneOf":[{"type":["string","boolean"]},"recursion","recursion"]},"type":"object"}]},"type":"array"},{"additionalProperties":{"oneOf":[{"type":["string","boolean"]},{"items":{"oneOf":[{"type":["string","boolean"]},"recursion","recursion"]},"type":"array"},"recursion"]},"type":"object"}]}"#,
            ),
            KNOWLEDGE,
        ),
    ]
    .into_iter()
    .map(|(location, stated, reason)| {
        let location = format!("/properties/rules/items/properties/{location}");
        differs("rule-registration", location.leak(), stated, reason)
    })
    .chain([differs(
        "rule-registration",
        "/properties/rules/items/required/knowledge",
        ByGateway,
        KNOWLEDGE,
    )])
    .collect()
}
