# Submit policy registrations

`POST /v1/policy-registrations` accepts a nonempty batch from GitHub Actions
with a verified GitHub OIDC token. The token must contain a valid full Git
branch ref under `refs/heads/` of at most 255 characters. A missing or invalid
branch claim returns 401. Authentication and the shared ingest allowance apply
before the gateway reads the request. An API key returns 403 with
`X-Reason: oidc_required`.

The [request schema](policy-registration.schema.json) accepts only `policies`
at the top level. Each entry supplies the repository `source`, directory
`path` (`.` for the root), `commit`, optionally `version` and the parsed
[policy document](policy-document.schema.json). The gateway checks the entire
batch before forwarding it. It rejects duplicate JSON keys at any depth with
`invalid_json` and malformed documents or exceeded collection bounds with
`invalid_document` (HTTP 400). Every policy source must equal the verified
repository, or the gateway returns 403 with `source_mismatch`.

Validation follows the ledger's policy registration and document contracts
(ledger:CON-0031, ledger:CON-0032). The entry and document both carry a version
that identifies the same numeric version, so `A.B` equals `A.B.0`, or neither
does. The version has no effect on what applies (why:DEC-0065). Assignments must
reference declared classes. Each assignment's stage dates must be real and
unique, and its minimum versions must stay the same or increase when sorted by date.
The `name` of an attribute class has 1 to 256 characters.
The optional `waivers` list follows the same contracts: each waiver names a
repository and a Rule Set with normalized identities, a `reason` of 1 to 1,024
characters and a real `expires` calendar date. A repository and Rule Set may
appear at most once. An absent and an empty list are equivalent.

Positive integer settings govern the collection bounds. The configured
gateway body limit applies to the incoming request. The forwarded JSON must
fit within the ledger's 2 MiB limit. Exceeding either byte limit returns 413
with `body_too_large`.

| Setting | Default | Scope |
|---|---:|---|
| `GATEWAY_POLICY_MAX_POLICIES` | 100 | Policies per batch |
| `GATEWAY_POLICY_MAX_CLASSES` | 100 | Classes per document |
| `GATEWAY_POLICY_MAX_ASSIGNMENTS` | 100 | Assignments per document |
| `GATEWAY_POLICY_MAX_STAGES` | 256 | Total stages across a document |
| `GATEWAY_POLICY_MAX_REPOSITORIES` | 256 | Repositories per explicit list |
| `GATEWAY_POLICY_MAX_WAIVERS` | 256 | Waivers per document |

The gateway forwards the batch once with `sender` set to the verified
repository and `ref` set to the verified branch. It returns HTTP 200 with the
validated [ledger receipt](policy-registration-receipt.schema.json), one
outcome in request order. Each outcome is `created` or `unchanged` and includes
the computed `v2:sha256:` digest of the submitted policy. The digest covers a
version only when the document has one. The ledger evaluates which branch a
binding follows and which registered state applies (why:DEC-0065).
