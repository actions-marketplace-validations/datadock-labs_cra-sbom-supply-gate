# EU CRA SBOM & Supply-Chain Policy Gate

Deterministic, zero-dependency **Node.js ESM CLI** and **`node24` GitHub Action** (`@datadock-labs/cra-sbom-supply-gate`) that generates **CycloneDX 1.6** & **SPDX 2.3** SBOMs, audits **EU Cyber Resilience Act (Regulation (EU) 2024/2847 Annex I / BSI TR-03183-2)** metadata readiness, enforces license policies, and flags **AI-slopsquatting / typosquatting** and supply-chain risks.

- **Zero runtime & dev dependencies** (`dependencies: {}`, `devDependencies: {}`)
- **Zero external network egress** (`externalEgress: false`)
- **Zero API keys, zero PII collected** (`piiCollected: false`)
- **Deterministic output** with SHA-256 manifest summary and SHA-512 component digests

## Quick Start (GitHub Action)

```yaml
name: EU CRA Supply-Chain Gate
on: [push, pull_request]

jobs:
  cra-gate:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: datadock-labs/cra-sbom-supply-gate@v1
        with:
          path: "."
          fail-on: "error"
          sbom-format: "cyclonedx"
          sbom-file: "sbom.cdx.json"
          sarif-file: "cra-results.sarif"
          csv-file: "cra-findings.csv"
          write-summary: "true"
```

### Action Inputs

| Input | Default | Description |
| --- | --- | --- |
| `path` | `.` | Directory to scan |
| `fail-on` | `error` | Failure threshold: `error`, `warning`, or `none` |
| `strict` | `false` | Fail on warnings as well as errors |
| `deny-licenses` | `""` | Comma-separated SPDX license patterns to deny |
| `config` | `""` | Path to `.cra-policy.json` |
| `sbom-format` | `cyclonedx` | `cyclonedx` (1.6) or `spdx` (2.3) |
| `sbom-file` | `""` | Output path for SBOM JSON |
| `sarif-file` | `""` | Output path for SARIF 2.1.0 report |
| `csv-file` | `""` | Output path for RFC 4180 CSV report |
| `write-summary` | `true` | Append Markdown summary to `GITHUB_STEP_SUMMARY` |

### Action Outputs

`status`, `cra-score`, `component-count`, `errors`, `warnings`, `sbom-file`, `sarif-file`.

## CLI Usage

```bash
# Scan directory, emit CycloneDX 1.6 + SPDX 2.3 SBOMs, SARIF 2.1.0, and CSV
cra-sbom-gate scan . \
  --sbom-cyclonedx sbom.cdx.json \
  --sbom-spdx sbom.spdx.json \
  --sarif results.sarif \
  --csv findings.csv

# Output deterministic JSON (with SHA-256 integrity envelope) or Markdown
cra-sbom-gate scan . --json
cra-sbom-gate scan . --markdown

# Generate standalone SBOM to stdout
cra-sbom-gate sbom . --format cyclonedx
cra-sbom-gate sbom . --format spdx

# List all 8 rules
cra-sbom-gate rules --json
```

Exit codes: `0` pass · `1` policy failure · `2` usage/configuration/runtime error.

## Supported Ecosystems

- **npm:** `package-lock.json` (v2/v3 + v1 fallback), `package.json`
- **Python (PyPI):** `requirements.txt` (including `requirements-*.txt`), `pyproject.toml` (PEP 621 & Poetry)
- **Go:** `go.mod` (`module`, `require`, `indirect`, `replace`)
- **Rust (Cargo):** `Cargo.lock`, `Cargo.toml`
- **Java / Kotlin (Maven & Gradle):** `pom.xml` (with `<properties>` interpolation), `build.gradle`, `build.gradle.kts`, `gradle.lockfile`

## Rules

| Rule ID | Default | Category | Description |
| --- | --- | --- | --- |
| `COPYLEFT_LICENSE_DENIED` | `error` (`warning` for WTFPL) | license | Blocks `GPL-*`, `AGPL-*`, `SSPL-*`, `BUSL-*`, `EUPL-*`; warns on `WTFPL`. |
| `UNDECLARED_OR_UNKNOWN_LICENSE` | `warning` | license | Flags components without a declared SPDX license. |
| `UNPINNED_DEPENDENCY` | `warning` | supply-chain | Flags `latest`, `*`, `^`, `~`, `>=`, `#main`/`#master`, dynamic Gradle `+`. |
| `AI_SLOPSQUATTING_SUSPECT` | `error` | supply-chain | Flags AI-hallucinated/typosquat package names via Levenshtein ≤ 1, Damerau transposition, known typosquat map, and placeholder patterns. |
| `INSECURE_PACKAGE_SOURCE` | `error` | supply-chain | Flags `http://`, direct IP URLs, URL shorteners, and raw archive URLs on untrusted hosts. |
| `LIFECYCLE_INSTALL_SCRIPT_RISK` | `error` | supply-chain | Flags `preinstall`/`install`/`postinstall` scripts calling `curl`, `wget`, `powershell`, `bash -c`, or `eval`. |
| `LOCKFILE_MISSING_OR_MISMATCH` | `warning` | integrity | Flags manifests missing lockfiles or direct dependencies absent from the lockfile. |
| `CRA_ANNEX_I_COMPLETENESS` | `warning` | cra-compliance | Reports EU CRA Annex I / BSI TR-03183-2 readiness score (`0-100`) and metadata gaps. |

## Configuration (`.cra-policy.json`)

```json
{
  "denyLicenses": ["GPL-*", "AGPL-*", "SSPL-*", "BUSL-*", "EUPL-*"],
  "allowLicenses": [],
  "allowUnpinned": false,
  "ignorePaths": ["fixtures", "examples"],
  "failOn": "error",
  "strict": false,
  "productName": "my-service",
  "productVersion": "1.2.3",
  "supplier": "Example Corp"
}
```

## Notes on Hash Provenance & Compliance

- When an upstream lockfile integrity hash (`sha512-...`, `sha256-...`, Cargo `checksum`, or pip `--hash`) is present, it is decoded and emitted directly with `datadock:hash-source: "lockfile-integrity"`.
- When an upstream integrity hash is unavailable, the SHA-512 of the declaring manifest/lockfile is attached with `datadock:hash-source: "source-file-sha512"` alongside `datadock:manifest-sha256` for full audit transparency.
- This tool automates deterministic technical-file checks and SBOM export; it does not constitute legal advice or formal EU conformity certification.

## License

MIT — Copyright (c) 2026 DataDock Labs.

## Companion IDE Tools (DataDock Labs)

- **JetBrains IDEs (Free, Offline):** [EU CRA SBOM & License Auditor on JetBrains Marketplace](https://plugins.jetbrains.com/plugin/37727-eu-cra-sbom--license-auditor)
- **VS Code & `stdio` MCP (Free, Offline):** [AI-Agent Safety Rail & Policy Workbench on VS Code Marketplace](https://marketplace.visualstudio.com/items?itemName=datadock-labs.ai-agent-safety-rail)
