# Operations (`OPS.md`)

## Runtime & Security Posture

- **Runtime:** Node.js `>=18` locally; GitHub Actions **`node24`** (`runs.using: "node24"`).
- **Dependencies:** Zero runtime dependencies, zero dev dependencies. Only Node built-in modules (`node:crypto`, `node:fs`, `node:path`, `node:perf_hooks`, `node:url`).
- **Network / Egress:** Strictly offline (`externalEgress: false`). No HTTP requests, no telemetry, no API keys.
- **Privacy:** Zero PII collected (`piiCollected: false`).

## Verification Commands

```bash
npm test
node bin/cra-sbom-gate.mjs rules --json
node bin/cra-sbom-gate.mjs scan . --json
```

## Release Checklist

1. Run `npm test` — all tests must pass with `0` failures.
2. Verify `action.yml` uses `runs.using: "node24"` and `description.length <= 125`.
3. Verify all files are UTF-8 without BOM and LF (`\n`).
4. Verify dogfood self-scan reports `0` errors and `0` warnings.
5. Tag release (`v1.x.x` + moving `v1` tag) only after explicit approval.
