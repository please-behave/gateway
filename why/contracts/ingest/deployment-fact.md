# Submit a deployment fact

Send one JSON object matching the [request schema](deployment-fact.schema.json)
to `POST /v1/facts/deployments` with `Authorization: Bearer <credential>`.

Use the registered target name and the deployed software's normalized Git
repository identity (why:DEC-0010). The subject may be any repository with
either an opaque release version or a full Git object ID. The gateway
preserves the supplied values. The authenticated sender owns the target
(why:DEC-0022, why:DEC-0023).

The gateway authenticates the credential, applies the shared public ingest
allowance, requires GitHub OIDC and validates the request in that order.
Missing or invalid credentials return `401 Unauthorized` with `WWW-Authenticate: Bearer`.
An unavailable signing-key fetch needed for GitHub OIDC returns
`503 Service Unavailable`. An exhausted allowance returns
`429 Too Many Requests` with `Retry-After` in whole seconds, rounded up.
Every admitted request consumes one slot, including forbidden, invalid
or oversized requests. API keys receive `403 Forbidden` before body
size checks and body validation.

The body limit is the configured limit capped at 2 MiB. An oversized body
returns `413 Content Too Large`. Malformed JSON, duplicate keys and schema
violations return an empty `400 Bad Request`. The public schema reserves
the owner, sender and authentication method for the gateway.

The gateway forwards the fact once on the same path to the ledger
(ledger:CON-0021) with the authenticated `sender` and `auth_method`.
The sender is the verified lowercase repository identity and the authentication
method is `github_oidc`. The ledger checks target registration
using the sender and target name.

| Status | Body | Meaning |
| --- | --- | --- |
| `201 Created` | `{"outcome":"created"}` | The ledger recorded a deployment event. |
| `200 OK` | `{"outcome":"unchanged"}` | The report matches the current deployment. |
| `400 Bad Request` | Empty | The ledger rejected the validated report because the target is unregistered for the sender. |

An unreachable ledger or a ledger server error returns `503 Service Unavailable`.
An unexpected status or invalid receipt returns `502 Bad Gateway`. The request
deadline covers inbound processing and the complete ledger exchange. Expiry
before forwarding returns `408 Request Timeout`. A connection timeout or
expiry during forwarding returns `504 Gateway Timeout`. Connection
establishment is capped at five seconds. These errors have empty bodies and carry a reason (see [Reasons for rejections](attestation.md#reasons-for-rejections)).
