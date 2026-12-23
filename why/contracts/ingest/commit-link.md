# Submit a commit link

Send a JSON document matching [the commit link schema](commit-link.schema.json)
to `POST /v1/commit-links` with `Authorization: Bearer <credential>`.
The document contains a repository without NUL characters, a full Git object ID for the commit
(40 or 64 hexadecimal characters), and 1 to 100 run IDs in the same UUID form
as [attestations](attestation.md). A commit link associates earlier Git-hook
runs with a commit (why:DEC-0068).

Authentication, the shared rate limit, body size limits, and deadlines work as
for [attestations](attestation.md). Error bodies are empty and each error carries a reason, see
[Reasons for rejections](attestation.md#reasons-for-rejections). API keys and GitHub OIDC are both accepted.
Invalid JSON, duplicate keys and schema violations, including a client-supplied
sender, return an empty `400 Bad Request`. The gateway lowercases the validated
repository. For GitHub OIDC, a mismatch between the normalized repository and
the verified sender returns an empty `403 Forbidden`. For an API key the
repository is self-asserted and the sender is the key label.

The gateway sends one JSON object to the ledger's `POST /v1/commit-links`
with `repository`, `commit`, `run_ids` and the authenticated `sender`.
It preserves the commit ID and the order and values of the run IDs.

| Status | Meaning |
| --- | --- |
| `201 Created` | The ledger confirmed creation with an empty body. |
| `503 Service Unavailable` | The ledger could not be reached or returned a server error. |
| `504 Gateway Timeout` | The connection or ledger exchange exceeded its deadline. |
| `502 Bad Gateway` | The ledger returned an unexpected status or a nonempty creation response. |
