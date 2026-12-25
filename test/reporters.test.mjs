import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  SARIF_SCHEMA,
  SARIF_VERSION,
  formatCsv,
  formatJson,
  formatMarkdown,
  formatSarif,
} from '../src/index.js';
import { sha256Hex } from '../src/core/utils.js';

function makeReport(findings = []) {
  return {
    tool: {
      name: '@datadock-labs/cra-sbom-supply-gate',
      version: '1.0.0',
      informationUri: 'https://github.com/datadock-labs/cra-sbom-supply-gate',
    },
    externalEgress: false,
    piiCollected: false,
    status: findings.some((f) => f.severity === 'error') ? 'fail' : 'pass',
    failed: findings.some((f) => f.severity === 'error'),
    failOn: 'error',
    strict: false,
    craScore: 80,
    manifestSummarySha256: 'a'.repeat(64),
    ecosystems: { npm: 3, pypi: 2 },
    counts: {
      filesScanned: 2,
      components: 5,
      errors: findings.filter((f) => f.severity === 'error').length,
      warnings: findings.filter((f) => f.severity === 'warning').length,
      total: findings.length,
    },
    rulesEvaluated: ['COPYLEFT_LICENSE_DENIED', 'AI_SLOPSQUATTING_SUSPECT'],
    durationMs: 1.5,
    findings,
  };
}

describe('Reporters (SARIF 2.1.0, Markdown, JSON, RFC 4180 CSV)', () => {
  it('formats valid SARIF 2.1.0 report with rules, POSIX URIs, and remediation metadata', () => {
    const report = makeReport([
      {
        ruleId: 'COPYLEFT_LICENSE_DENIED',
        severity: 'error',
        file: 'sub\\package-lock.json',
        line: 12,
        component: 'gpl-lib@1.0.0',
        message: 'Denied license GPL-3.0-only',
        remediation: 'Replace with MIT alternative.',
      },
    ]);
    const sarif = JSON.parse(formatSarif(report));
    assert.equal(sarif.$schema, SARIF_SCHEMA);
    assert.equal(sarif.version, SARIF_VERSION);
    assert.equal(sarif.runs.length, 1);
    assert.equal(sarif.runs[0].properties.externalEgress, false);
    assert.equal(sarif.runs[0].properties.piiCollected, false);
    assert.equal(sarif.runs[0].properties.craScore, 80);
    assert.equal(sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri, 'sub/package-lock.json');
    assert.equal(sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uriBaseId, '%SRCROOT%');
    assert.equal(sarif.runs[0].results[0].locations[0].physicalLocation.region.startLine, 12);
    assert.equal(sarif.runs[0].results[0].properties.remediation, 'Replace with MIT alternative.');
  });

  it('formats Markdown GitHub Step Summary with CRA score table and ecosystem breakdown', () => {
    const md = formatMarkdown(makeReport([
      {
        ruleId: 'AI_SLOPSQUATTING_SUSPECT',
        severity: 'error',
        file: 'package.json',
        line: 4,
        message: 'Suspect | package `lodahs`',
        remediation: 'Use `lodash`.',
      },
    ]));
    assert.ok(md.includes('EU CRA SBOM & Supply-Chain Policy Gate'));
    assert.ok(md.includes('**FAIL**'));
    assert.ok(md.includes('**80/100**'));
    assert.ok(md.includes('| `npm` | 3 |'));
    assert.ok(md.includes('| `pypi` | 2 |'));
    assert.ok(md.includes('Suspect \\| package `lodahs`'));
  });

  it('formats clean Markdown summary when there are zero findings', () => {
    const md = formatMarkdown(makeReport([]));
    assert.ok(md.includes('**PASS**'));
    assert.ok(md.includes('zero findings'));
  });

  it('caps Markdown table at 50 rows and appends truncation note', () => {
    const many = Array.from({ length: 55 }, (_, i) => ({
      ruleId: 'UNDECLARED_OR_UNKNOWN_LICENSE',
      severity: 'warning',
      file: 'package-lock.json',
      line: i + 1,
      message: `Missing license #${i}`,
      remediation: 'Add license',
    }));
    const md = formatMarkdown(makeReport(many));
    assert.ok(md.includes('Showing first 50 of 55 findings'));
  });

  it('formats JSON report with verifiable SHA-256 integrity envelope and zero-egress flags', () => {
    const jsonText = formatJson(makeReport([]));
    const parsed = JSON.parse(jsonText);
    assert.equal(parsed.externalEgress, false);
    assert.equal(parsed.piiCollected, false);
    assert.equal(parsed.integrity.algorithm, 'SHA-256');
    const copy = { ...parsed };
    delete copy.integrity;
    assert.equal(parsed.integrity.sha256, sha256Hex(JSON.stringify(copy)));
  });

  it('formats RFC 4180 CRLF CSV and neutralizes formula injection payloads', () => {
    const csv = formatCsv(makeReport([
      {
        ruleId: 'AI_SLOPSQUATTING_SUSPECT',
        severity: 'error',
        component: '=CMD("calc")',
        file: 'package.json',
        line: 3,
        message: '+SUM(A1:A2), "bad"\nline',
        remediation: '@evil',
      },
      {
        ruleId: 'UNPINNED_DEPENDENCY',
        severity: 'warning',
        component: '-dash',
        file: 'requirements.txt',
        line: 1,
        message: '\ttabbed',
        remediation: '\rcr',
      },
    ]));
    assert.ok(csv.includes('\r\n'), 'CSV must use CRLF line endings');
    assert.ok(csv.endsWith('\r\n'));
    assert.ok(csv.includes('"\'=CMD(""calc"")"'));
    assert.ok(csv.includes('"\'+SUM(A1:A2), ""bad""\nline"'));
    assert.ok(csv.includes("'@evil"));
    assert.ok(csv.includes("'-dash"));
    assert.ok(csv.includes("'\ttabbed"));
  });
});
