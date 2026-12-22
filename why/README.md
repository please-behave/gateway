# Why

This directory holds the Why of the gateway: its requirements, decisions, components and API contracts. It follows the [Why documentation approach](https://github.com/why-first/why), whose purpose, principles and shared decisions are not repeated here.

## Artifacts

| Artifact | Purpose |
|---|---|
| **[Requirement](requirements/README.md)** | A binding, verifiable condition the gateway must satisfy. |
| **[Component](components/README.md)** | A cohesive part of the compiled product with one responsibility, its files and its boundaries. |
| **Decision** | A significant architectural choice with its context and rationale. |
| **[API Contract](contracts/README.md)** | An interface, its compatibility boundary and exact obligations. |

The [Why specification](https://github.com/why-first/why/tree/main/spec) defines the permitted structure of each kind. Requirements, components and decisions are one `REQ-NNNN.yaml`, `COMP-NNNN.yaml` or `DEC-NNNN.yaml` file each, named after their ID. IDs are permanent and never reused.

## References

References are recorded in one direction, from the more volatile artifact to the more stable one, and reverse relationships are derived:

- a contract names the requirements it specifies,
- a requirement names the decisions that shaped it,
- a component names the requirements it implements and the components it depends on,
- a decision names only the decisions it supersedes.

A requirement may also cite a decision of another repository by qualifying its ID with the alias that [`repository.yaml`](repository.yaml) declares for it, as in `why:DEC-0002`.

Decisions stay authoritative unless a newer decision supersedes them. Requirements stay authoritative unless marked `obsolete: true`.

The `why` ruleset of [why-rules](https://github.com/why-first/why-rules) fails when an artifact violates its schema, an ID is duplicated, a local reference does not resolve or a qualified reference uses an undeclared alias. Artifacts that contradict each other are resolved explicitly, never silently.
