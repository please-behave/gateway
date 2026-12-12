# Submit rule registrations

Send JSON matching the [request schema](rule-registration.schema.json) to
`POST /v1/rule-registrations` with `Authorization: Bearer <credential>`. The
`commit` is the Git object ID of the registering revision. Rules are identified
by normalized Git host and path, repository-relative rule directory (`.` for
the root), source-local ID and owner-assigned version in the form `A.B` or
`A.B.C` of at most 64 characters (why:DEC-0010 and why:DEC-0039). The gateway checks that the source starts with a Git host
without a port. Reviews supply their effective blocking value and the prompt
before parameter substitution.

Each rule carries its complete parsed `definition` and a `files` object that
maps each tracked file path of the rule directory to its `sha256:` content
hash, even when it is empty. The optional `shared_files` object does the same
for the shared files outside the rule directory (why:DEC-0040). The gateway
enforces the bounds of the ledger contract: a definition object has up to 256
properties with keys of up to 256 characters, arrays have up to 1,024
entries, strings up to 65,536 characters and integers are signed 64-bit. Each
file map has up to 4,096 paths of 1 to 256 characters, each a relative path
without empty, `.` or `..` segments, backslashes or NUL, and a hash of the
form `sha256:` and 64 lowercase hexadecimal digits. Only this version 2 shape
is accepted. A request in the earlier shape, without `definition` and `files`,
is rejected as `400` with the reason `invalid_document`.

Each rule carries its complete [rule knowledge document](https://github.com/please-behave/cli/blob/main/why/contracts/rule-knowledge/rule.schema.json).
The gateway checks required fields and bounds, and forwards unfamiliar
knowledge fields that fit the ledger's digest data types. Text limits in the
schema count Unicode characters. Duplicate object members are rejected,
including keys that would collide under the ledger's newline normalization.

The gateway authenticates using an API key or GitHub OIDC, applies the
per-instance rate limit for the key or GitHub OIDC repository, requires GitHub
OIDC, checks the body size and validates the whole batch in that order. All
public ingest endpoints share the allowance for that identity. Every admitted
request consumes a slot, including forbidden requests. The sender is the
verified repository, normalized to lowercase as `github.com/<owner>/<name>`.
Every rule's `source` must equal that sender before any rule is forwarded.
The public body limit is the lower of `GATEWAY_MAX_BODY_BYTES` and 2 MiB. The serialized ledger request,
including the authenticated sender, must also fit the ledger's 2 MiB limit.

The gateway sends the commit and rules once with the authenticated sender to
the [ledger registration endpoint](https://github.com/please-behave/ledger/blob/main/why/contracts/ingest/rule-registration.md).
A valid ledger response yields `200 OK` and a JSON object with an `outcomes`
array in request order. Each entry has an `outcome` of `created`,
`unchanged` or `conflict` and a `digest` in the ledger's canonical
`v2:sha256:` format. The gateway rejects a receipt with a digest in another
format as `502 Bad Gateway`. Repeating the same registration reports `unchanged` for already stored
versions with the same digest. A conflict affects only the corresponding rule.

Error bodies are empty. Each error carries a reason, see [Reasons for rejections](attestation.md#reasons-for-rejections).

| Status | Meaning |
| --- | --- |
| `401 Unauthorized` | The bearer credential is missing or invalid, or its GitHub OIDC repository is outside the allowlist. The response includes `WWW-Authenticate: Bearer`. |
| `429 Too Many Requests` | The API key or GitHub OIDC repository has exhausted its allowance. The response includes `Retry-After` in whole seconds, rounded up. |
| `413 Content Too Large` | The public body or the serialized ledger request exceeds its limit. |
| `400 Bad Request` | The JSON is malformed or violates the contract, including a client-supplied `sender`. |
| `403 Forbidden` | The request used an API key, or a rule source differs from the authenticated GitHub OIDC sender. |
| `408 Request Timeout` | The request deadline expired before forwarding. |
| `503 Service Unavailable` | The signing-key fetch needed for GitHub OIDC failed, or the ledger could not be reached or returned a server error. |
| `504 Gateway Timeout` | The ledger connection or exchange, including receipt delivery, timed out. |
| `502 Bad Gateway` | The ledger returned an unexpected status or an invalid receipt. The gateway logs the failure without either document. |
