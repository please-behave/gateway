# Submit a push record

Send a JSON document matching [the push record schema](push.schema.json)
to `POST /v1/pushes` with `Authorization: Bearer <credential>`.
At `pre-push` the CLI sends one record per push (why:DEC-0068). It contains:

- `repository`;
- an optional `run_id`, the ID of the pre-push run;
- `ref_updates`, 1 to 20 updated references in the order of the push, each
  with its name `ref` (not empty, without NUL characters), its `old` object ID,
  null for a created reference, and its `new` object ID;
- `commits`, the 1 to 100 outgoing commits in push order, each with its full
  object ID `commit` and the `run_ids` of the 0 to 100 Git-hook runs assigned
  to it, at most 1,000 run IDs in the record;
- `truncated`, true when the outgoing range had more commits than the record
  carries.

Object IDs and run IDs use the form of the [commit link](commit-link.md).

Authentication, the shared rate limit, body size limits, and deadlines work as
for [attestations](attestation.md). Error bodies are empty and each error carries a reason, see
[Reasons for rejections](attestation.md#reasons-for-rejections). API keys and GitHub OIDC are both accepted;
the execution point rule for API keys does not apply because a push record is
not an attestation. Invalid JSON, duplicate keys and schema violations,
including a client-supplied sender and more than 1,000 run IDs in total, return
an empty `400 Bad Request`. The gateway lowercases the validated repository.
For GitHub OIDC, a mismatch between the normalized repository and the verified
sender returns an empty `403 Forbidden`. For an API key the repository is
self-asserted and the sender is the key label.

The gateway sends one JSON object to the ledger's `POST /v1/pushes`
with `repository`, `run_id` when present, `ref_updates`, `commits`, `truncated`
the authenticated `sender`,
`received_at` and `delivery_id` (see [Outages of the ledger](attestation.md#outages-of-the-ledger)). It preserves the object IDs and the order and
values of the reference updates, commits and run IDs.

| Status | Meaning |
| --- | --- |
| `201 Created` | The ledger confirmed creation with an empty body. |
| `202 Accepted` | The gateway accepted the record and passes it on to the ledger later, with an empty body. See [Outages of the ledger](attestation.md#outages-of-the-ledger). |
| `503 Service Unavailable` | The ledger does not take the record at the moment, and the buffer is full or turned off. |
| `504 Gateway Timeout` | The buffer is turned off, and the connection or ledger exchange exceeded its deadline. |
| `502 Bad Gateway` | The ledger returned an unexpected status or a nonempty creation response. |
