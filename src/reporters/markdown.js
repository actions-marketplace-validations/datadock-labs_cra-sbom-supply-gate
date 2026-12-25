import { escapeMarkdownCell } from '../core/utils.js';

const MAX_TABLE_ROWS = 50;

export function formatMarkdown(report) {
  const passed = report.status === 'pass';
  const badge = passed ? 'PASS' : 'FAIL';
  const icon = passed ? '\u2705' : '\u274c';
  const counts = report.counts || {};
  const lines = [];

  lines.push(`## ${icon} EU CRA SBOM & Supply-Chain Policy Gate — **${badge}**`);
  lines.push('');
  lines.push('| Metric | Value |');
  lines.push('| --- | --- |');
  lines.push(`| Fail Threshold | \`${escapeMarkdownCell(report.failOn || 'error')}\`${report.strict ? ' (strict)' : ''} |`);
  lines.push(`| EU CRA Annex I Score | **${report.craScore ?? 0}/100** |`);
  lines.push(`| Manifests Scanned | ${counts.filesScanned ?? 0} |`);
  lines.push(`| Components Parsed | ${counts.components ?? 0} |`);
  lines.push(`| Errors | **${counts.errors ?? 0}** |`);
  lines.push(`| Warnings | **${counts.warnings ?? 0}** |`);
  lines.push(`| Total Findings | ${counts.total ?? 0} |`);
  lines.push(`| External Egress / PII | \`false\` / \`false\` |`);
  lines.push(`| Duration | ${report.durationMs ?? 0} ms |`);
  lines.push('');

  const ecoEntries = Object.entries(report.ecosystems || {}).sort((a, b) => a[0].localeCompare(b[0]));
  if (ecoEntries.length > 0) {
    lines.push('### Ecosystems');
    lines.push('');
    lines.push('| Ecosystem | Components |');
    lines.push('| --- | --- |');
    for (const [eco, count] of ecoEntries) {
      lines.push(`| \`${escapeMarkdownCell(eco)}\` | ${count} |`);
    }
    lines.push('');
  }

  const findings = report.findings || [];
  if (findings.length === 0) {
    lines.push('All EU CRA SBOM, license, and supply-chain checks passed with zero findings.');
    lines.push('');
    return `${lines.join('\n')}`;
  }

  lines.push('### Findings');
  lines.push('');
  lines.push('| Severity | Rule | Location | Message | Remediation |');
  lines.push('| --- | --- | --- | --- | --- |');

  const visible = findings.slice(0, MAX_TABLE_ROWS);
  for (const f of visible) {
    const sevBadge = f.severity === 'error' ? '\ud83d\udd34 error' : '\ud83d\udfe1 warning';
    const location = `\`${escapeMarkdownCell(f.file)}:${f.line}\``;
    const message = escapeMarkdownCell(f.message);
    const remediation = escapeMarkdownCell(f.remediation || '-');
    lines.push(`| ${sevBadge} | \`${escapeMarkdownCell(f.ruleId)}\` | ${location} | ${message} | ${remediation} |`);
  }

  lines.push('');
  if (findings.length > MAX_TABLE_ROWS) {
    lines.push(
      `_Showing first ${MAX_TABLE_ROWS} of ${findings.length} findings. Use the JSON, CSV, or SARIF report for the full list._`,
    );
    lines.push('');
  }

  return `${lines.join('\n')}`;
}
