import { escapeCsvCell } from '../core/utils.js';

const HEADERS = [
  'severity',
  'ruleId',
  'component',
  'file',
  'line',
  'message',
  'remediation',
];

export function formatCsv(report) {
  const rows = [HEADERS.map(escapeCsvCell).join(',')];
  for (const f of report.findings || []) {
    rows.push(
      [
        f.severity || '',
        f.ruleId || '',
        f.component || '',
        f.file || '',
        f.line ?? 1,
        f.message || '',
        f.remediation || '',
      ]
        .map(escapeCsvCell)
        .join(','),
    );
  }
  // RFC 4180 CRLF line endings
  return `${rows.join('\r\n')}\r\n`;
}
