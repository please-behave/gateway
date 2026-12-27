# Submit an attestation

Send a JSON document matching [the attestation schema](attestation.schema.json)
to `POST /v1/attestations` with `Authorization: Bearer <credential>`. The URL version identifies the
API and the document's `schema_version` identifies the reported format.

The gateway assigns the sender from the API key label or the verified GitHub OIDC
repository, normalized to lowercase as `github.com/<owner>/<name>`.

The gateway processes the request in this order. Error responses have empty bodies and carry a reason (see [Reasons for rejections](#reasons-for-rejections)).

1. Authenticate the bearer credential using the configured API key or GitHub
   OIDC method. A missing or invalid credential, including a GitHub OIDC token
   for a repository outside the allowlist, returns `401 Unauthorized` with a
   `WWW-Authenticate: Bearer` challenge. An unavailable signing-key fetch
   needed for GitHub OIDC returns `503 Service Unavailable`.
2. Apply the per-instance rate limit for the API key or GitHub OIDC repository.
   Every admitted request consumes one slot, including forbidden, invalid or
   oversized requests. An exhausted allowance returns `429 Too Many Requests` with `Retry-After` in whole
   seconds, rounded up to the next second when necessary.
3. Enforce the request body size limit and validate the JSON structure.
   An oversized body returns `413 Content Too Large`. Malformed JSON or a
   schema violation, including a client-supplied sender, returns
   `400 Bad Request`. For API-key submissions, an omitted execution point array
   is treated as empty for validation. If the request deadline expires before
   forwarding, the gateway returns `408 Request Timeout`.
4. Normalize the validated `repository` to lowercase for either authentication
   method (why:DEC-0029). For GitHub OIDC, require the normalized repository to
   equal the sender. For API keys, require the top-level `execution_points`
   array to contain at least one point and every point to be `pre-commit`,
   `commit-msg` or `pre-push`. The repository is self-asserted for an API key.
   Either permission failure returns `403 Forbidden`.
5. Submit the canonical ledger envelope with the authenticated sender and
   `auth_method`: `github_oidc` for a verified GitHub OIDC token, `api_key` for
   an API key. Both are derived from the authentication, never from the
   document: a client-supplied `auth_method` is a schema violation and returns
   `400 Bad Request`. For GitHub OIDC the envelope also carries `ci_run_url`
   (see [Address of the CI run](#address-of-the-ci-run)). `received_at` and
   `delivery_id` are described under [Outages of the ledger](#outages-of-the-ledger). The conversion preserves all other attestation fields and
   values.

| Status | Meaning |
| --- | --- |
| `201 Created` | The ledger confirmed creation. The JSON response contains the ledger's version 7 UUID in `id`. |
| `202 Accepted` | The gateway accepted the attestation and passes it on to the ledger later. The body is empty. See [Outages of the ledger](#outages-of-the-ledger). |
| `503 Service Unavailable` | The ledger does not take the attestation at the moment, and the buffer is full or turned off. |
| `504 Gateway Timeout` | The buffer is turned off, and the connection or ledger exchange exceeded its deadline, including receipt delivery. |
| `502 Bad Gateway` | The ledger returned an unexpected response, such as `400` after gateway validation or `201` without a valid creation receipt. |

The configured request deadline covers both inbound processing and the ledger
exchange. Establishing a ledger connection is also capped at five seconds.
For a `502`, the gateway logs the failure without the submitted document or
the ledger response body.

## Outages of the ledger

Attestations, [commit links](commit-link.md) and [push records](push.md) report
what happened in a run, and their senders repeat them at most while no gateway
takes them. When the ledger cannot be reached, returns a server error, does not
answer within ten seconds or the shorter request timeout, or its answer cannot
be read, the gateway keeps such a report and answers `202 Accepted`
(why:DEC-0078). While it holds reports, new ones join them. It passes them on in
the order of receipt.

A `202` means that the ledger has not confirmed the report. The ledger can still
refuse it, and the gateway gives it up when it reaches the maximum age or when
the instance ends before the ledger is back and has no directory for its
reports. A sender treats `202` as success and does not repeat the request.

On every such delivery the gateway adds two fields to the envelope and sends
them unchanged on every attempt:

- `received_at`, when it received the report, in RFC 3339 UTC;
- `delivery_id`, the ID it returns in `X-Request-Id`, by which the ledger
  recognizes a repeated delivery.

Both are schema violations when a client supplies them. The other endpoints
never answer `202`: their senders need the ledger's answer and can repeat.

## Address of the CI run

For a verified GitHub OIDC token whose `run_id` and `run_attempt` claims are
both strings of decimal digits without a leading zero (at most 20 and 6 digits),
the gateway adds `ci_run_url` to the envelope:
`https://<sender>/actions/runs/<run_id>/attempts/<run_attempt>`, where the
sender is the verified repository. A token without the claims, or with a claim
that fails this check, authenticates as before and the field is left out; the
request never fails because of it. An API key never produces the field. A
client-supplied `ci_run_url` is a schema violation and returns `400 Bad Request`.
The address belongs to the envelope only and is never read from the document.

## Commit and agent

An attestation whose `execution_points` includes `check` must include
`commit`. Other execution points can report without a commit. A supplied
`commit` is a full object ID of 40 or 64 hexadecimal characters. An attestation
may include `agent` as an opaque, self-reported string of 1 to 256 Unicode
characters without NUL. The gateway preserves supplied values and leaves
omitted fields absent in the ledger envelope.

An attestation may include a self-reported `run_id` for one Git-hook run
(why:DEC-0068). The field accepts a UUID in hyphenated hexadecimal form and
the gateway forwards it unchanged when supplied. This optional field retains
the existing API and document format versions.

An attestation may include `context`, an opaque, self-reported string of 1 to
128 characters without NUL that names what differs between runs of one
execution point at one commit (why:DEC-0034). Both authentication methods may
send it at any execution point. It changes no authorization rule and the
gateway gives it no behavior: it forwards a supplied value unchanged and
leaves an omitted field absent in the ledger envelope. This optional field
retains the existing API and document format versions.

## Rule metadata

The `repository` and each result's `id` contain no NUL characters.

Each result keeps its run-scoped `id` and may include a `rule` object with
`source` (the normalized Git repository identity), `path` (the
repository-relative rule directory) and `id` (the rule ID within that source),
as defined by why:DEC-0010. All three are required when `rule` is present.
The source and path are each bounded to 256 characters, and the rule ID to 128.

An identity may also carry `version` and `digest`. These fields must appear
together. A version is at most 64 characters and has the form `A.B` or `A.B.C`, where
each part is a non-negative decimal integer with no leading zeros
(why:DEC-0039). The digest is a string of at most 128 characters. The gateway
does not check its scheme: a `v1:sha256:` digest of an earlier CLI and a
`v2:sha256:` digest are both accepted and forwarded unchanged
(why:DEC-0056). All fields
must be non-empty and contain no NUL characters. Unknown fields are rejected.

This optional extension retains the existing API and document format versions.
The gateway accepts attestations that omit `rule` and forwards supplied rule
metadata unchanged in the canonical ledger envelope.

## Result duration

Each result may include `duration_ms`, the self-reported duration of the rule
in milliseconds (why:DEC-0067). It is an integer from 0 to 86,400,000; a
negative value, a larger value, a float, a string or `null` is rejected with
`400 Bad Request`. Absent means unknown. The gateway forwards a supplied
value unchanged and leaves an omitted field absent. This optional field
retains the existing API and document format versions.

## Bound Rule Sets

The optional `rule_sets` array reports the Rule Sets bound during the run
(why:DEC-0018). Each entry requires `source`, `path`, `id`, `version` and
`execution_points`. The source is a normalized Git repository identity with
a host and no port. The path is the repository-relative directory, with
`.` for the repository root. Source and path are each at most 256 characters.
The ID consists of 1 to 128 ASCII letters, digits, underscores or hyphens.
The version follows the same `A.B` or `A.B.C` syntax and 64-character limit
as rule metadata. Unknown fields are rejected.

The array may contain up to 100 bindings. Each binding reports 1 to 64
execution points as non-empty strings of up to 128 characters without NUL
characters. The gateway accepts attestations with the array omitted or empty
and preserves the field and its values when forwarding the envelope. This
extension retains the existing API and document format versions.

## Reasons for rejections

Every response that the gateway produces with a status other than `2xx`
carries a reason in the response header `X-Reason`, except `401 Unauthorized`,
which has none so that credentials cannot be probed; only the gateway's log
names its cause. The bodies stay empty.
A reason is a stable identifier of a case: lowercase letters, digits and
underscores, starting with a letter, at most 64 characters. A code is never
renamed or reused (why:DEC-0070). Every response also carries `X-Request-Id`,
the ID that the gateway generates for the request and writes to its log; a
value supplied by the client is ignored.

| Status | `X-Reason` | Case |
| --- | --- | --- |
| `400` | `invalid_json` | The body is not strict JSON: malformed, with duplicate keys, or unreadable. |
| `400` | `invalid_document` | The document violates its schema, supplies a sender, carries an invalid repository value, or has an invalid registration or batch structure. |
| `400` | `target_unregistered` | The ledger rejected a validated deployment fact because the target is unregistered for the sender. |
| `403` | `oidc_required` | An API key was used where GitHub OIDC is required. |
| `403` | `repository_mismatch` | The document repository differs from the verified GitHub OIDC repository. |
| `403` | `source_mismatch` | A registered item names a source other than the verified repository. |
| `403` | `execution_point_not_allowed` | An API-key attestation has no execution points or one that is not allowed. |
| `404` | `not_found` | The path is not supported. |
| `405` | `method_not_allowed` | The method is not supported for the path. |
| `408` | `request_timeout` | The request deadline expired before the gateway forwarded the request. |
| `409` | `release_conflict` | The ledger reported a conflict for the release fact. |
| `413` | `body_too_large` | The body exceeds the limit. |
| `429` | `rate_limited` | The allowance is exhausted. |
| `500` | `internal_error` | The gateway failed on its own. |
| `502` | `ledger_unexpected_response` | The ledger answered with an unexpected status or an invalid receipt, or the answer could not be read. |
| `503` | `ledger_unreachable` | The ledger could not be reached or returned a server error, or a report did not fit into the buffer. |
| `503` | `signing_keys_unavailable` | The GitHub OIDC signing keys could not be fetched. |
| `504` | `ledger_timeout` | The connection or the ledger exchange exceeded its deadline. |
