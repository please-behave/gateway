//! @verifies REQ-0020, REQ-0024, REQ-0025

use super::super::{API_KEY, REPOSITORY, SigningFixture, claims, ingest_config};
use super::{
    IngestServer, LedgerStub, expect_status, fixtures::expect_reason, post, start_gateway,
    start_gateway_with_config,
};
use crate::policy_registration::PATH;
use serde_json::{Value, json};
use std::time::Duration;

const BRANCH: &str = "refs/heads/Policy/Rollout";

fn branch_token(reference: Option<Value>) -> String {
    let signer = SigningFixture::first();
    let mut claims = claims("Example/Project");
    if let Some(reference) = reference {
        claims["ref"] = reference;
    }
    signer.sign(&claims, "first")
}

fn batch() -> Value {
    json!({"policies": [{
        "source": REPOSITORY,
        "path": ".",
        "commit": "0123456789abcdef0123456789abcdef01234567",
        "version": "1.2",
        "document": {
            "kind": "please-behave/policy",
            "format": 2,
            "version": "1.2.0",
            "classes": {"all": {"type": "all"}},
            "assignments": [{
                "rule_set": {"source": "git.example.org/team/rules", "path": ".", "id": "base"},
                "classes": ["all"],
                "stages": [
                    {"date": "2027-02-01", "minimum_version": "1.10"},
                    {"date": "2027-01-01", "minimum_version": "1.9"}
                ]
            }]
        }
    }]})
}

fn receipt(outcomes: &[&str]) -> Value {
    json!({"outcomes": outcomes.iter().enumerate().map(|(index, outcome)| {
        json!({"outcome": outcome, "digest": format!("v2:sha256:{index:064x}")})
    }).collect::<Vec<_>>()})
}

fn register(gateway: &IngestServer, token: &str, body: &Value) -> String {
    post(gateway, PATH, Some(token), "", &body.to_string())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwards_the_verified_branch_and_relays_policy_outcomes_in_order() {
    let receipt = receipt(&["created", "unchanged", "created"]);
    let ledger = LedgerStub::reply(200, &receipt.to_string());
    let gateway = start_gateway(1, 8192, 1000, ledger.address).await;
    let token = branch_token(Some(json!(BRANCH)));
    let mut request = batch();
    request["policies"] = Value::Array(vec![request["policies"][0].clone(); 3]);

    let response = register(&gateway, &token, &request);
    expect_status(&response, 200);
    let response_body = response.split_once("\r\n\r\n").unwrap().1;
    assert_eq!(
        serde_json::from_str::<Value>(response_body).unwrap(),
        receipt
    );
    let (headers, body) = ledger
        .requests
        .recv_timeout(Duration::from_secs(1))
        .unwrap();
    assert_eq!(headers[0], "POST /v1/policy-registrations HTTP/1.1");
    assert!(
        !headers
            .iter()
            .any(|header| header.starts_with("authorization:"))
    );
    request["sender"] = json!(REPOSITORY);
    request["ref"] = json!(BRANCH);
    assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), request);
    assert!(ledger.requests.try_recv().is_err());
    let logs = String::from_utf8(gateway.logs.0.lock().unwrap().clone()).unwrap();
    assert!(!logs.contains(BRANCH) && !logs.contains(&token));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejects_unverified_policy_attribution_and_invalid_branches() {
    let ledger = LedgerStub::reply(200, "{}");
    let gateway = start_gateway(30, 4096, 1000, ledger.address).await;
    let token = branch_token(Some(json!(BRANCH)));
    expect_reason(&register(&gateway, API_KEY, &batch()), 403, "oidc_required");

    let mut mismatched = batch();
    let mut other = mismatched["policies"][0].clone();
    other["source"] = json!("github.com/example/other");
    mismatched["policies"].as_array_mut().unwrap().push(other);
    expect_reason(
        &register(&gateway, &token, &mismatched),
        403,
        "source_mismatch",
    );
    for field in ["sender", "ref"] {
        let mut spoofed = batch();
        spoofed[field] = json!("client");
        expect_reason(
            &register(&gateway, &token, &spoofed),
            400,
            "invalid_document",
        );
    }
    for reference in [
        None,
        Some(json!(42)),
        Some(json!("refs/tags/v1")),
        Some(json!("refs/pull/42/merge")),
        Some(json!("refs/heads/")),
        Some(json!("refs/heads/main..other")),
        Some(json!("refs/heads/feature/bad.lock")),
        Some(json!("refs/heads/.hidden")),
        Some(json!("refs/heads/trailing/")),
        Some(json!("refs/heads/contains a space")),
        Some(json!(format!("refs/heads/{}", "a".repeat(245)))),
    ] {
        expect_status(&register(&gateway, &branch_token(reference), &batch()), 401);
    }
    assert!(ledger.requests.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bounds_the_name_of_an_attribute_class_at_256_characters() {
    let ledger = LedgerStub::reply(200, &receipt(&["created"]).to_string());
    let gateway = start_gateway(2, 8192, 1000, ledger.address).await;
    let token = branch_token(Some(json!(BRANCH)));
    let named = |length| {
        let mut request = batch();
        request["policies"][0]["document"]["classes"]["named"] =
            json!({"type": "attribute", "name": "é".repeat(length), "values": ["a"]});
        request
    };
    expect_status(&register(&gateway, &token, &named(256)), 200);
    expect_reason(
        &register(&gateway, &token, &named(257)),
        400,
        "invalid_document",
    );
}

fn waiver() -> Value {
    json!({
        "repository": "github.com/example/legacy",
        "rule_set": {"source": "git.example.org/team/rules", "path": ".", "id": "base"},
        "reason": "Migration pending",
        "expires": "2027-06-30"
    })
}

fn with_waivers(waivers: Value) -> Value {
    let mut request = batch();
    request["policies"][0]["document"]["waivers"] = waivers;
    request
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwards_valid_waivers_and_accepts_an_empty_or_absent_list() {
    let ledger = LedgerStub::reply(200, &receipt(&["created"]).to_string());
    let gateway = start_gateway(10, 8192, 1000, ledger.address).await;
    let token = branch_token(Some(json!(BRANCH)));
    let mut other = waiver();
    other["rule_set"]["id"] = json!("other");
    let mut longest = waiver();
    longest["reason"] = json!("x".repeat(1024));
    let accepted = [
        with_waivers(json!([waiver(), other])),
        with_waivers(json!([longest])),
        with_waivers(json!([])),
        batch(),
    ];
    for request in accepted {
        expect_status(&register(&gateway, &token, &request), 200);
        let (_, body) = ledger
            .requests
            .recv_timeout(Duration::from_secs(1))
            .unwrap();
        let forwarded: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            forwarded["policies"][0]["document"]["waivers"],
            request["policies"][0]["document"]["waivers"]
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejects_invalid_waivers_and_enforces_the_waiver_bound() {
    let ledger = LedgerStub::reply(200, "{}");
    let gateway = start_gateway(40, 1_048_576, 1000, ledger.address).await;
    let token = branch_token(Some(json!(BRANCH)));
    let too_many = with_waivers(json!(
        (0..257)
            .map(|index| {
                let mut waiver = waiver();
                waiver["repository"] = json!(format!("github.com/example/repo-{index}"));
                waiver
            })
            .collect::<Vec<_>>()
    ));
    let mut invalid = vec![
        with_waivers(json!({})),
        with_waivers(json!([waiver(), waiver()])),
        too_many.clone(),
    ];
    for (pointer, value) in [
        ("/repository", json!("example.org:443/team/legacy")),
        ("/repository", json!("")),
        ("/rule_set/source", json!("example.org:443/team/rules")),
        ("/rule_set/path", json!("/absolute")),
        ("/rule_set/id", json!("Bad ID")),
        ("/rule_set", json!("base")),
        ("/reason", json!("")),
        ("/reason", json!("x".repeat(1025))),
        ("/reason", json!(7)),
        ("/expires", json!("2027-02-29")),
        ("/expires", json!("2027-6-30")),
        ("/expires", json!("2027-06-30T00:00:00Z")),
        ("/expires", json!(2027)),
    ] {
        let mut entry = waiver();
        *entry.pointer_mut(pointer).unwrap() = value;
        invalid.push(with_waivers(json!([entry])));
    }
    for field in ["repository", "rule_set", "reason", "expires"] {
        let mut entry = waiver();
        entry.as_object_mut().unwrap().remove(field);
        invalid.push(with_waivers(json!([entry])));
    }
    let mut extra = waiver();
    extra["note"] = json!("x");
    invalid.push(with_waivers(json!([extra])));
    for request in &invalid {
        expect_reason(
            &register(&gateway, &token, request),
            400,
            "invalid_document",
        );
    }
    assert!(ledger.requests.try_recv().is_err());

    let ledger = LedgerStub::reply(200, &receipt(&["created"]).to_string());
    let mut config = ingest_config(1);
    config.policy_limits.waivers = 257;
    let gateway = start_gateway_with_config(config, 1_048_576, 1000, ledger.address).await;
    expect_status(&register(&gateway, &token, &too_many), 200);
    assert!(ledger.requests.recv_timeout(Duration::from_secs(1)).is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejects_invalid_policy_documents_and_duplicate_keys() {
    let ledger = LedgerStub::reply(200, "{}");
    let gateway = start_gateway(20, 4096, 1000, ledger.address).await;
    let token = branch_token(Some(json!(BRANCH)));
    for (pointer, value) in [
        ("/version", json!("1.3")),
        ("/document/version", json!("1.2.1")),
        ("/document/format", json!(1)),
        ("/document/assignments/0/classes/0", json!("undeclared")),
        (
            "/document/assignments/0/rule_set/source",
            json!("example.org:443/team/rules"),
        ),
        ("/document/assignments/0/stages/0/date", json!("2027-02-29")),
        ("/document/assignments/0/stages/0/date", json!("2027-01-01")),
        (
            "/document/assignments/0/stages/0/minimum_version",
            json!("1.8"),
        ),
    ] {
        let mut invalid = batch();
        *invalid["policies"][0].pointer_mut(pointer).unwrap() = value;
        expect_reason(
            &register(&gateway, &token, &invalid),
            400,
            "invalid_document",
        );
    }
    let duplicate = batch()
        .to_string()
        .replace(r#""format":2"#, r#""format":2,"format":2"#);
    expect_reason(
        &post(&gateway, PATH, Some(&token), "", &duplicate),
        400,
        "invalid_json",
    );
    let oversized = format!("{:>4097}", batch().to_string());
    expect_reason(
        &post(&gateway, PATH, Some(&token), "", &oversized),
        413,
        "body_too_large",
    );
    assert!(ledger.requests.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enforces_each_default_policy_bound_and_accepts_an_operator_override() {
    let ledger = LedgerStub::reply(200, "{}");
    let gateway = start_gateway(10, 1_048_576, 1000, ledger.address).await;
    let token = branch_token(Some(json!(BRANCH)));
    let mut policies = batch();
    policies["policies"] = Value::Array(vec![policies["policies"][0].clone(); 101]);
    let mut classes = batch();
    let document = &mut classes["policies"][0]["document"];
    for index in 0..100 {
        document["classes"][format!("class-{index}")] = json!({"type": "all"});
    }
    let mut assignments = batch();
    let items = &mut assignments["policies"][0]["document"]["assignments"];
    *items = Value::Array(vec![items[0].clone(); 101]);
    let mut stages = batch();
    let items = &mut stages["policies"][0]["document"]["assignments"];
    let mut assignment = items[0].clone();
    assignment["stages"] = json!(
        (0..129)
            .map(|year| {
                json!({"date": format!("{:04}-01-01", 2027 + year), "minimum_version": "1.0"})
            })
            .collect::<Vec<_>>()
    );
    *items = json!([assignment, assignment]);
    let mut repositories = batch();
    repositories["policies"][0]["document"]["classes"]["all"] = json!({
        "type": "repositories",
        "repositories": (0..257).map(|index| format!("github.com/example/repo-{index}")).collect::<Vec<_>>()
    });
    for invalid in [&policies, &classes, &assignments, &stages, &repositories] {
        expect_reason(
            &register(&gateway, &token, invalid),
            400,
            "invalid_document",
        );
    }
    assert!(ledger.requests.try_recv().is_err());

    let ledger = LedgerStub::reply(200, &receipt(&["created"]).to_string());
    let mut config = ingest_config(1);
    config.policy_limits.stages = 258;
    let gateway = start_gateway_with_config(config, 1_048_576, 1000, ledger.address).await;
    expect_status(&register(&gateway, &token, &stages), 200);
    assert!(ledger.requests.recv_timeout(Duration::from_secs(1)).is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejects_a_policy_receipt_with_the_wrong_count_or_digest() {
    let token = branch_token(Some(json!(BRANCH)));
    let mut invalid_digest = receipt(&["created"]);
    invalid_digest["outcomes"][0]["digest"] = json!("v2:sha256:invalid");
    for invalid in [
        receipt(&["created", "unchanged"]),
        receipt(&["conflict"]),
        invalid_digest,
    ] {
        let ledger = LedgerStub::reply(200, &invalid.to_string());
        let gateway = start_gateway(1, 4096, 1000, ledger.address).await;
        expect_reason(
            &register(&gateway, &token, &batch()),
            502,
            "ledger_unexpected_response",
        );
    }
}

// The "empty without a version" vector of ledger:CON-0033.
const UNVERSIONED_DOCUMENT: &str =
    r#"{"kind":"please-behave/policy","format":2,"classes":{},"assignments":[]}"#;
const UNVERSIONED_DIGEST: &str =
    "v2:sha256:fb8b50fe7ba17bd4436c8184c26af3c232c94ce033eaab91c9c8229e985ded1f";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accepts_a_policy_without_a_version_and_relays_its_digest() {
    let receipt = json!({"outcomes": [{"outcome": "created", "digest": UNVERSIONED_DIGEST}]});
    let ledger = LedgerStub::reply(200, &receipt.to_string());
    let gateway = start_gateway(1, 8192, 1000, ledger.address).await;
    let token = branch_token(Some(json!(BRANCH)));
    let mut request = batch();
    request["policies"][0]
        .as_object_mut()
        .unwrap()
        .remove("version");
    request["policies"][0]["document"] = serde_json::from_str(UNVERSIONED_DOCUMENT).unwrap();

    let response = register(&gateway, &token, &request);
    expect_status(&response, 200);
    let response_body = response.split_once("\r\n\r\n").unwrap().1;
    assert_eq!(
        serde_json::from_str::<Value>(response_body).unwrap(),
        receipt
    );
    let (_, body) = ledger
        .requests
        .recv_timeout(Duration::from_secs(1))
        .unwrap();
    request["sender"] = json!(REPOSITORY);
    request["ref"] = json!(BRANCH);
    assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), request);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejects_a_version_carried_by_only_the_entry_or_the_document() {
    let ledger = LedgerStub::reply(200, "{}");
    let gateway = start_gateway(2, 4096, 1000, ledger.address).await;
    let token = branch_token(Some(json!(BRANCH)));
    for pointer in ["", "/document"] {
        let mut invalid = batch();
        invalid["policies"][0]
            .pointer_mut(pointer)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove("version");
        expect_reason(
            &register(&gateway, &token, &invalid),
            400,
            "invalid_document",
        );
    }
    assert!(ledger.requests.try_recv().is_err());
}
