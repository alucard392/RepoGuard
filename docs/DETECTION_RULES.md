# Detection rules and limitations

The scanner is local-first and heuristic. It combines provider-specific token patterns, context-aware credential assignments, private-key markers, sensitive-file checks, and a high-entropy fallback. Findings are always redacted before they leave the detector.

## Detection design

- Provider-specific patterns are preferred over broad generic matching.
- Generic assignments use credential-related key names and reject common placeholders.
- Entropy is a fallback signal, not proof that a value is a credential.
- Known non-secret values such as UUIDs and common hash/checksum lengths are filtered.
- Overlapping matches are deduplicated so a token is not reported again as a generic secret.
- Private-key content is redacted even when the exact key format is not recognized.
- Baseline identity hashes are computed from raw line data and persisted only as SHA-256 digests.

## Rule families

Rule IDs include provider tokens and keys, private keys, generic secret assignments, high-entropy values, database connection strings, sensitive filenames, oversized files, and repository metadata hygiene. Use SARIF output to see the rule IDs present in a particular scan.

## False positives and false negatives

A high-entropy value may be a checksum, generated identifier, or encrypted data. Review medium-severity findings before suppressing them. A clean scan is not proof that a repository contains no secrets: obfuscation, split values, unsupported providers, unusual encodings, and secrets in ignored or unreadable files can be missed.

Do not add live credential verification to the default scanner. Verification would require network access, may expose credentials to a third party, and can create account or audit side effects. The default engine remains offline and read-only.

## Improving coverage responsibly

When adding a detector:

1. Add a narrow provider-specific expression and a rule ID.
2. Add synthetic positive tests and realistic negative tests.
3. Confirm the raw value is never present in snippets, exceptions, JSON, SARIF, or GUI details.
4. Test overlaps with generic and entropy rules.
5. Document confidence and remediation.
6. Avoid using real credentials in tests, screenshots, or issue reports.
