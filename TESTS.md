# Tests (`TESTS.md`)

Run the full zero-dependency test suite using Node's built-in test runner:

```bash
npm test
```

## Test Coverage Areas

- **`test/parsers.test.mjs`:** All 6 ecosystems (`package-lock.json` v2/v3 & v1, `package.json`, `requirements.txt`, `pyproject.toml`, `go.mod`, `Cargo.lock`/`Cargo.toml`, `pom.xml`, `build.gradle`/`build.gradle.kts`, `gradle.lockfile`), `purl` encoding, integrity hash decoding, and deduplication.
- **`test/sbom.test.mjs`:** CycloneDX 1.6 JSON schema fields, deterministic `serialNumber` & ordering, `SHA-512` & `SHA-256` digests, SPDX 2.3 JSON structure/relationships/`externalRefs`, EU CRA Annex I / BSI TR-03183-2 completeness audit scoring.
- **`test/rules.test.mjs`:** All 8 deterministic policy rules plus explicit false-positive guards ensuring real packages (`lodash`, `requests`, `express`, `axios`, `colors`, `cross-env`, `urllib3`, `beautifulsoup4`, `spring-boot-starter`) never trigger `AI_SLOPSQUATTING_SUSPECT`.
- **`test/reporters.test.mjs`:** SARIF 2.1.0, Markdown Step Summary, SHA-256 integrity JSON (`externalEgress: false`, `piiCollected: false`), and RFC 4180 CRLF CSV with CWE-1236 formula injection neutralization.
- **`test/cli-and-action.test.mjs`:** CLI `scan`, `sbom`, `rules`, `--help`, `--version`, exit codes `0`/`1`/`2`, config errors, and GitHub Action `INPUT_*`, `GITHUB_OUTPUT`, `GITHUB_STEP_SUMMARY`, and output artifacts.
- **`test/hygiene.test.mjs`:** `package.json` zero-dep check, `action.yml` `node24` & `description <= 125` check, UTF-8 without BOM & LF line endings across all files, and dogfood self-scan (`0` errors, `0` warnings).
