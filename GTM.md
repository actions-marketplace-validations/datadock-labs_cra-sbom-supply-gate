# Go-To-Market (`GTM.md`)

## Positioning

- **Product:** `@datadock-labs/cra-sbom-supply-gate` (M18 — Plan v5.0)
- **Target Audience:** EU-selling software teams, DevSecOps engineers, and maintainers adopting AI coding agents who need reproducible SBOMs and deterministic supply-chain policy checks inside GitHub Actions.
- **Core Differentiators:**
  - Single zero-dependency **`node24`** GitHub Action + standalone CLI (zero supply-chain bloat in the gate itself).
  - Dual **CycloneDX 1.6** + **SPDX 2.3** SBOM export with **EU CRA Annex I / BSI TR-03183-2** readiness score.
  - Deterministic offline **AI-slopsquatting & typosquatting** detection (Levenshtein + Damerau transposition + placeholder patterns).
  - Strict offline posture (`externalEgress: false`, `piiCollected: false`, no API keys).

## Distribution Channels (Open-Source Gate)

- GitHub Marketplace listing (`node24`, description `<= 125` chars, `check-circle` green branding).
- npm package `@datadock-labs/cra-sbom-supply-gate` (MIT, zero dependencies).
- Developer documentation & release notes under `datadock-labs`.

## Pricing & Commercial Status

- **Current phase:** Free, MIT-licensed open-source release (no paid tier, no telemetry, no account/billing required).
- **Future optional extension (requires explicit approval & revenue gate):** Hosted multi-repo EU CRA technical-file archive / evidence dashboards.
