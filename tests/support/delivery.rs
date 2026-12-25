use serde_json::Value;

/// The JSON object the ledger received, without the fields that identify the delivery.
pub(crate) fn delivered(body: &[u8]) -> Value {
    let mut envelope: Value = serde_json::from_slice(body).expect("JSON envelope");
    let fields = envelope.as_object_mut().expect("envelope is an object");
    for field in ["received_at", "delivery_id"] {
        assert!(fields.remove(field).is_some(), "missing {field}");
    }
    envelope
}
