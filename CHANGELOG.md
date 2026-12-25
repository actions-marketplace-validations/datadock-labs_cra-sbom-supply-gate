# Changelog

All notable changes to `@datadock-labs/cra-sbom-supply-gate` are documented here.

## 1.0.0 — 2026-12-25

- Initial zero-dependency Node.js ESM CLI (`bin/cra-sbom-gate.mjs`) and `node24` GitHub Action (`action.yml`, `bin/action-entry.mjs`).
- Added deterministic parsers for `package-lock.json` (v2/v3 + v1), `package.json`, `requirements.txt`, `pyproject.toml`, `go.mod`, `Cargo.lock`, `Cargo.toml`, `pom.xml`, `build.gradle`, `build.gradle.kts`, and `gradle.lockfile`.
- Added deterministic **CycloneDX 1.6 JSON** and **SPDX 2.3 JSON** SBOM generators with `purl`, licenses, upstream/source-file `SHA-512` hashes, and `SHA-256` manifest bundle digest.
- Added EU CRA (`Regulation (EU) 2024/2847 Annex I` / `BSI TR-03183-2`) completeness audit (`0-100` score).
- Added 8 deterministic policy rules including `COPYLEFT_LICENSE_DENIED`, `UNDECLARED_OR_UNKNOWN_LICENSE`, `UNPINNED_DEPENDENCY`, `AI_SLOPSQUATTING_SUSPECT`, `INSECURE_PACKAGE_SOURCE`, `LIFECYCLE_INSTALL_SCRIPT_RISK`, `LOCKFILE_MISSING_OR_MISMATCH`, and `CRA_ANNEX_I_COMPLETENESS`.
- Added SARIF 2.1.0, Markdown Step Summary, SHA-256 integrity JSON, and formula-injection-safe RFC 4180 CRLF CSV reporters.
- Added comprehensive `node:test` suite verifying parsers, SBOM schemas, all 8 rules, false-positive guards, reporters, CLI exit codes, GitHub Action wiring, UTF-8/LF hygiene, and dogfood self-scan.
