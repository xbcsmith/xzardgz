# SARIF 2.1.0 JSON Schema

## Provenance

| Field           | Value                                                           |
| --------------- | --------------------------------------------------------------- |
| Schema version  | SARIF 2.1.0                                                     |
| Upstream URL    | `https://json.schemastore.org/sarif-2.1.0.json`                 |
| Upstream source | JSON Schema Store (sourced from oasis-tcs/sarif-spec)           |
| Retrieved       | 2026-09-10                                                      |
| Purpose         | Golden-file JSON Schema validation in Phase 0 and Phase 5 tests |

## Usage

`sarif-2.1.0.schema.json` is vendored here for offline, reproducible test
execution. It is used by `tests/sast_phase0.rs` to verify the schema is valid
JSON Schema, and will be used by `output/sarif.rs` tests in Phase 5 to validate
generated SARIF 2.1.0 output.

## Notes

The vendored file declares
`"$schema": "https://json-schema.org/draft/2020-12/schema"` and has no `$id`
keyword. Its definitions live under the legacy `definitions` keyword and are
referenced with in-document `#/definitions/...` pointers. The provenance row
above records the origin as originally vendored and has not been re-verified
byte-for-byte against upstream. `tests/sast_phase0.rs` verifies only that the
file is valid JSON and a valid JSON Schema document.

The schema is self-contained: every `$ref` is an in-document pointer and no
external sub-schemas are required.
