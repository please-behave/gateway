# API contracts

An API is a compatibility boundary between a producer and its consumers. A contract defines one part of that boundary; contracts in the same API share one compatibility version.

## Representation

Each API directory contains an `api.yaml`, validated by the [contract index schema](https://github.com/why-first/why/blob/main/spec/contract-index.schema.json) of the Why specification. The index records the stable `API-NNNN` ID, the name, the compatibility version and the contracts. Each contract records a globally unique, stable `CON-NNNN` ID, a name, a Markdown document, an optional structural JSON schema and the requirements it specifies. IDs are never reused. Document and schema paths are relative to the index, stay inside the directory and are not reached through symbolic links.

## Settings

[`settings.json`](settings.json) lists every environment variable of the gateway for the operation guide of the platform repository ([REQ-0034](../requirements/REQ-0034.yaml)). It belongs to no API. `format` is the version of its structure. Each setting has a `name`, `required`, `default` (null without one) and `secret`, which marks a value that belongs in a secret store. A setting that is needed only together with another one is not `required`. The meanings are in the [README](../../README.md#configuration).

## Authority

Requirements state the product promises; contracts define their exact interfaces. A structural schema defines fields, types and representable constraints. Its Markdown document defines meaning, sequencing, errors and conditions that need validation beyond the schema. Do not repeat field tables or bounds in both places.

Contracts and requirements must agree. Resolve contradictions with the owner; existing code never silently changes a contract.
