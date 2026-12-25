import { performance } from 'node:perf_hooks';
import { createDefaultConfig, shouldFailGate } from './config.js';
import { ALL_RULES } from './rules.js';
import {
  TOOL_NAME,
  TOOL_URI,
  TOOL_VERSION,
  auditCraCompleteness,
} from './sbom.js';
import { toPosixPath } from './utils.js';

const SEVERITY_ORDER = {
  error: 0,
  warning: 1,
};

function normalizeFinding(finding, rule, severityOverride) {
  const severity = severityOverride || finding.severity || rule.defaultSeverity || 'warning';
  return {
    ruleId: finding.ruleId || rule.id,
    severity: severity === 'error' ? 'error' : 'warning',
    message: String(finding.message || rule.description),
    file: toPosixPath(finding.file || '.'),
    line: Number.isInteger(finding.line) && finding.line > 0 ? finding.line : 1,
    ...(finding.component ? { component: String(finding.component) } : {}),
    ...(finding.remediation ? { remediation: String(finding.remediation) } : {}),
  };
}

function compareFindings(a, b) {
  const sevDiff = (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9);
  if (sevDiff !== 0) return sevDiff;
  const fileDiff = a.file.localeCompare(b.file);
  if (fileDiff !== 0) return fileDiff;
  const lineDiff = a.line - b.line;
  if (lineDiff !== 0) return lineDiff;
  return a.ruleId.localeCompare(b.ruleId) || a.message.localeCompare(b.message);
}

export function runPolicyGate(scanResult, config = createDefaultConfig(), rules = ALL_RULES) {
  const startedAt = performance.now();
  const disabledSet = new Set((config.disableRules || []).map((id) => id.toUpperCase()));
  const severityOverrides = config.ruleSeverities || {};

  const craAudit = auditCraCompleteness(scanResult);

  const activeRules = rules.filter((rule) => {
    const id = rule.id.toUpperCase();
    if (disabledSet.has(id)) return false;
    if (severityOverrides[id] === 'off') return false;
    return true;
  });

  const context = {
    ...scanResult,
    craAudit,
    config,
  };

  const findings = [];
  for (const rule of activeRules) {
    const overrideSev = severityOverrides[rule.id.toUpperCase()] || null;
    const rawFindings = rule.evaluate(context) || [];
    for (const raw of rawFindings) {
      findings.push(normalizeFinding(raw, rule, overrideSev));
    }
  }

  findings.sort(compareFindings);

  let errors = 0;
  let warnings = 0;
  for (const f of findings) {
    if (f.severity === 'error') errors += 1;
    else warnings += 1;
  }

  const effectiveFailOn = config.failOn || 'error';
  const strict = Boolean(config.strict);
  const failed = shouldFailGate({
    errors,
    warnings,
    failOn: effectiveFailOn,
    strict,
  });

  const ecosystems = {};
  for (const comp of scanResult.components || []) {
    ecosystems[comp.ecosystem] = (ecosystems[comp.ecosystem] || 0) + 1;
  }

  const durationMs = Math.max(0, Math.round((performance.now() - startedAt) * 100) / 100);

  return {
    tool: {
      name: TOOL_NAME,
      version: TOOL_VERSION,
      informationUri: TOOL_URI,
    },
    externalEgress: false,
    piiCollected: false,
    status: failed ? 'fail' : 'pass',
    failed,
    failOn: effectiveFailOn,
    strict,
    craScore: craAudit.score,
    craAudit,
    manifestSummarySha256: scanResult.manifestSummarySha256 || '',
    ecosystems,
    counts: {
      filesScanned: scanResult.filesScanned || 0,
      components: (scanResult.components || []).length,
      errors,
      warnings,
      total: findings.length,
    },
    rulesEvaluated: activeRules.map((r) => r.id),
    durationMs,
    components: scanResult.components || [],
    findings,
  };
}
