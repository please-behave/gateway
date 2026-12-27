# Working on the Gateway

## Boundaries

- The gateway shares no state between instances and stores nothing on disk except the reports it buffers, and those only in the directory that the operator names ([DEC-0009](why/decisions/DEC-0009.yaml)). Counters and the GitHub OIDC signing-key cache live only in the memory of one instance.
- Trust decisions belong to the proxy in front of it. Never read a client address and never rely on a forwarded header.
- Never log or echo credentials, including the `Authorization` header and API keys. Keep keys only as hashes and compare them in constant time.
- Validate structure and format, including bounds, before anything is forwarded.
- Never forward a sender that the client supplied. Derive the sender from the authenticated API key label or verified GitHub OIDC repository.

## Tests

- Test support files compile into several crates through `#[path]`. `tests/support/ingest.rs` belongs to `tests/ingest.rs`, `tests/reasons.rs` and, through `tests/github_oidc/ingest.rs`, to the library's unit tests, because `src/github_oidc.rs` includes `tests/github_oidc/mod.rs`. A helper in such a file must be used or reachable in every crate that compiles it, or the lint reports it as dead code.
