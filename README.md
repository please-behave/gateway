# Gateway

[![build](https://github.com/please-behave/gateway/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/please-behave/gateway/actions/workflows/ci.yml) [![audit](https://github.com/please-behave/gateway/actions/workflows/dependency-audit.yml/badge.svg?branch=main)](https://github.com/please-behave/gateway/actions/workflows/dependency-audit.yml) [![release](https://img.shields.io/github/v/release/please-behave/gateway?display_name=tag&sort=semver)](https://github.com/please-behave/gateway/releases) [![license](https://img.shields.io/badge/license-PolyForm%20Noncommercial%201.0.0-3949ab.svg)](https://polyformproject.org/licenses/noncommercial/1.0.0/)

[![tests](https://christianpflugradt.github.io/badges-and-stuff/please-behave-gateway/tests.svg)](https://christianpflugradt.github.io/badges-and-stuff/) [![coverage](https://christianpflugradt.github.io/badges-and-stuff/please-behave-gateway/coverage.svg)](https://christianpflugradt.github.io/badges-and-stuff/) [![LOC](https://christianpflugradt.github.io/badges-and-stuff/please-behave-gateway/loc.svg)](https://christianpflugradt.github.io/badges-and-stuff/)

The gateway is the sender-facing entry point for the Please Behave platform.

To run it, use a version of the [Please Behave platform](https://github.com/please-behave/platform): it names versions of all components that were tested together and explains the installation.

It is released as the container image `ghcr.io/please-behave/gateway`. The purpose and principles of Please Behave are in the [Why repository](https://github.com/please-behave/why).

## Configuration

The gateway is configured through environment variables. An optional variable that is set but empty counts as unset. The gateway exits with status 1 before serving requests when a value is invalid or a required one is missing or empty, and logs the variable and the problem as one JSON line at level `error`.

| Variable | Required | Default | Description |
|---|---:|---|---|
| `GATEWAY_LEDGER_URL` | yes | — | Absolute `http` or `https` URL whose origin serves the ledger ingest endpoints. Use a URL without embedded credentials. The service starts and stays ready without it. |
| `GATEWAY_BIND_ADDR` | no | `0.0.0.0:8080` | Socket address on which to listen. |
| `GATEWAY_MAX_BODY_BYTES` | no | `1048576` | Positive maximum request-body size in bytes. |
| `GATEWAY_REQUEST_TIMEOUT_MS` | no | `30000` | Positive maximum request duration in milliseconds, including authentication and the ledger exchange. Ledger connection establishment is also capped at five seconds. |
| `GATEWAY_LOG` | no | `info` | Log filter in the [tracing filter syntax](https://docs.rs/tracing-subscriber/latest/tracing_subscriber/filter/struct.EnvFilter.html), for example `info` or `gateway=debug`. A value that cannot be parsed stops the start. |
| `GATEWAY_API_KEYS` | no | empty | Comma-separated `<sender>:<SHA-256 hex hash>` entries. An empty or absent value disables API key authentication. |
| `GATEWAY_GITHUB_OIDC_REPOSITORIES` | no | empty | Comma-separated GitHub OIDC allowlist of `<owner>/<name>` and `<owner>/*` entries, matched case-insensitively. The wildcard covers all repositories of the organization or personal account. An empty or absent value disables GitHub OIDC. |
| `GATEWAY_GITHUB_OIDC_AUDIENCE` | with GitHub OIDC | — | Expected audience in the GitHub Actions token, compared exactly. |
| `GATEWAY_RATE_LIMIT_PER_MINUTE` | no | `60` | Positive request allowance per API key or GitHub OIDC repository and gateway instance, shared across public ingest. Each 60-second window starts with the first request for that identity or with the first request after the previous window expires. |
| `GATEWAY_BUFFER_MAX_BYTES` | no | `67108864` | Maximum total size in bytes of the reports the gateway holds during an outage of the ledger. `0` turns the buffer off. |
| `GATEWAY_BUFFER_MAX_AGE_SECONDS` | no | `3600` | Time from 1 to 43200 seconds after which the gateway gives up a held report. |
| `GATEWAY_BUFFER_DIRECTORY` | no | empty | Directory in which this instance also writes the reports it holds, so that they [survive a restart](#reports-that-survive-a-restart). An empty or absent value keeps them only in memory. |

The gateway requires a ledger of version 3.7.0 or later.

The gateway writes structured JSON logs to standard error, one line per request with its route, status, duration and, for every status other than 2xx, a reason. Successful health and readiness checks are not logged. For each request it generates an ID, returns it in the `X-Request-Id` response header, writes it as `span.request_id` on every line of the request and sends it to the ledger in `X-Request-Id`. Every response other than 2xx except 401 carries its reason in the `X-Reason` header ([codes](why/contracts/ingest/attestation.md#reasons-for-rejections)). The logs omit credentials, submitted documents and ledger response bodies.

A `401` tells the sender nothing about its cause. The `reason` in the log does:

| Code | Case |
| --- | --- |
| `credential_missing` | The request has no `Authorization` header. |
| `credential_malformed` | The `Authorization` header is not exactly one bearer credential. |
| `api_key_unknown` | No configured API key matches the credential. |
| `oidc_disabled` | The credential has the form of a GitHub OIDC token, but GitHub OIDC is not enabled. |
| `oidc_token_malformed` | The token has an unsupported algorithm, lacks a key ID or a required claim, or cannot be read. |
| `oidc_signing_key_unknown` | GitHub's signing keys contain none with the key ID of the token. |
| `oidc_signature_invalid` | The signature of the token is wrong. |
| `oidc_issuer_mismatch` | The token was not issued by GitHub Actions. |
| `oidc_audience_mismatch` | The audience of the token differs from `GATEWAY_GITHUB_OIDC_AUDIENCE`. |
| `oidc_token_expired` | The token has expired. |
| `oidc_token_not_yet_valid` | The token is not valid yet. |
| `oidc_repository_not_allowed` | `GATEWAY_GITHUB_OIDC_REPOSITORIES` does not cover the repository of the token. |
| `oidc_branch_missing` | A policy registration came from a run without a valid branch ref. |

At start the gateway asks the ledger once whether it is ready. If it is not, the gateway logs the warning `ledger not ready at start` and serves requests anyway.

The [policy registration contract](why/contracts/ingest/policy-registration.md) lists the six `GATEWAY_POLICY_MAX_*` settings and their defaults.

## Ingest

Run `gateway keygen <sender>` to print a random bearer key once and the entry to add to `GATEWAY_API_KEYS`. A sender label can contain 1 to 128 ASCII letters, digits, dots, underscores or hyphens. Give the bearer key to the sender and deploy the same hash entries to every gateway instance. To rotate a key, add a new entry with the same label, switch the sender to the new key, then remove the old entry from all instances.

API keys and GitHub OIDC can be enabled independently. With GitHub OIDC enabled, grant the GitHub Actions job `id-token: write` and request an ID token for the configured audience. Set the request header to `Authorization: Bearer <credential>` with the API key or GitHub OIDC token. When GitHub OIDC is enabled, compact JWT credentials are reserved for that method.

API keys are for agent environments. They authorize commit links, push records and attestations with one or more execution points, all from `pre-commit`, `commit-msg` and `pre-push`. The gateway uses the key label as the sender and accepts the environment's self-reported repository. GitHub OIDC is required for registrations, release and deployment facts, and attestations at `check` or other execution points. API-key permission failures return `403 Forbidden` with an empty body after consuming one slot in the shared rate limit.

The gateway lowercases the repository in every attestation, commit link and push record. For GitHub OIDC the gateway uses `github.com/<owner>/<name>` in lowercase as the sender. The normalized repository of attestations, commit links and push records and every registered rule or Rule Set source must equal that sender. The release fact repository must also equal that sender. For deployments, the sender owns the target and the deployed software may come from any repository. Write access to an allowed repository confers authority to register versions for its own source.

Policy registrations require GitHub OIDC with a verified Git branch ref. Each policy source must equal the verified repository.

See the public ingest contracts for [attestations](why/contracts/ingest/attestation.md), [commit links](why/contracts/ingest/commit-link.md), [push records](why/contracts/ingest/push.md), [rule registrations](why/contracts/ingest/rule-registration.md), [Rule Set registrations](why/contracts/ingest/rule-set-registration.md), [policy registrations](why/contracts/ingest/policy-registration.md), [deployment target registrations](why/contracts/ingest/target-registration.md), [release facts](why/contracts/ingest/release-fact.md), and [deployment facts](why/contracts/ingest/deployment-fact.md).

## Outages of the ledger

When the ledger does not take an attestation, commit link or push record at the moment, the gateway holds it in memory, answers `202 Accepted` and passes it on once the ledger is back ([contract](why/contracts/ingest/attestation.md#outages-of-the-ledger)). Registrations, release facts and deployment facts still fail with `503` or `504`, because their senders need the answer of the ledger.

Each instance holds its own reports. When it receives SIGTERM, it finishes the open requests and then tries for at most five seconds to pass on what it holds. Without a [directory](#reports-that-survive-a-restart), whatever is left is lost, as after a crash, so update the ledger and the gateway one after the other.

The gateway logs the warning `buffering began` with the reason and, once it holds nothing more, the line `buffering ended` with the number of reports in `passed_on`. Each report it gives up is logged as the warning `delivery lost` with the ID of its request and one of these reasons:

| Code | Case |
| --- | --- |
| `delivery_expired` | The report reached `GATEWAY_BUFFER_MAX_AGE_SECONDS`. |
| `delivery_refused` | The ledger refused the report or gave an unexpected answer. |
| `gateway_stopped` | The gateway ended before the ledger took the report, and the report was not in the directory. |

### Reports that survive a restart

Set `GATEWAY_BUFFER_DIRECTORY` to a directory on a persistent volume. The gateway then writes each report there before it answers `202 Accepted`, and after a restart it passes on what it finds. The image contains the directory `/var/lib/gateway` for this purpose, which belongs to the user of the gateway:

```yaml
services:
  gateway:
    environment:
      GATEWAY_BUFFER_DIRECTORY: /var/lib/gateway
    volumes:
      - gateway-buffer:/var/lib/gateway

volumes:
  gateway-buffer:
```

- A directory belongs to one instance. A second instance that names the same one does not start.
- A directory of the host must be writable for the user `65532`. The gateway does not start when it cannot write there.
- When a report cannot be written later, for example because the disk is full, the gateway logs the error `delivery not written, it is held in memory only` and still accepts it.
- The files contain the reports in plain text, readable only for the user of the gateway. They are removed once the ledger has the report or the gateway gives it up.

## Development

Run `mise install` and then `mise run setup`. Setup fetches the ingest schemas of the ledger release that `mise.toml` pins as `LEDGER_SCHEMA_VERSION` into the git-ignored `vendor/ledger-schemas`. A test compares the gateway's ingest schemas with them, because the ledger owns the payload of these contracts.

## Health endpoints

`GET /healthz` reports liveness and `GET /readyz` reports whether the service completed valid configuration. Both return `204 No Content`. The image declares port 8080, the default of `GATEWAY_BIND_ADDR`. Readiness uses local configuration only.

The image contains no shell, so the binary checks itself: `gateway healthcheck` requests `/readyz` of the instance in the same container and exits with 0 on a success status and with 1 otherwise, with one line on standard error that says why. It waits at most two seconds and reads only `GATEWAY_BIND_ADDR`: it connects to the loopback address of that address family at its port, so the instance has to listen on loopback or on all interfaces. The image declares no `HEALTHCHECK`; the setup that runs the container decides whether and how often to call the command, for example in Compose:

```yaml
services:
  gateway:
    image: ghcr.io/please-behave/gateway:<version>
    healthcheck:
      test: ["CMD", "/usr/local/bin/gateway", "healthcheck"]
      interval: 10s
      timeout: 5s
```
