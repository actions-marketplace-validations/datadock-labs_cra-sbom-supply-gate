import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  formatCsv,
  formatMarkdown,
  formatSarif,
  generateCycloneDx,
  generateSpdx,
  resolveConfig,
  runPolicyGate,
  scanProject,
} from '../src/index.js';
import {
  escapeGitHubAnnotationProperty,
  escapeGitHubAnnotationValue,
} from '../src/core/utils.js';

function getInput(name, env = process.env) {
  const upper = name.toUpperCase();
  const underscored = upper.replace(/-/g, '_');
  const val = env[`INPUT_${upper}`] ?? env[`INPUT_${underscored}`] ?? '';
  return String(val).trim();
}

function parseBool(value, defaultValue = false) {
  if (value === '' || value === undefined || value === null) return defaultValue;
  const normalized = String(value).trim().toLowerCase();
  if (normalized === 'true' || normalized === '1' || normalized === 'yes') return true;
  if (normalized === 'false' || normalized === '0' || normalized === 'no') return false;
  return defaultValue;
}

function appendOutput(outputFile, outputs) {
  if (!outputFile) return;
  fs.mkdirSync(path.dirname(path.resolve(outputFile)), { recursive: true });
  const lines = [];
  for (const [key, rawValue] of Object.entries(outputs)) {
    const value = String(rawValue ?? '');
    if (value.includes('\n') || value.includes('\r')) {
      const delimiter = `EOF_${key.replace(/[^a-zA-Z0-9]/g, '_')}`;
      lines.push(`${key}<<${delimiter}`);
      lines.push(value);
      lines.push(delimiter);
    } else {
      lines.push(`${key}=${value}`);
    }
  }
  fs.appendFileSync(outputFile, `${lines.join('\n')}\n`, 'utf8');
}

function emitAnnotations(findings) {
  for (const f of findings) {
    const level = f.severity === 'error' ? 'error' : 'warning';
    const file = escapeGitHubAnnotationProperty(f.file);
    const title = escapeGitHubAnnotationProperty(f.ruleId);
    const msg = escapeGitHubAnnotationValue(`[${f.ruleId}] ${f.message}`);
    const linePart = f.line > 0 ? `,line=${f.line}` : '';
    process.stdout.write(`::${level} file=${file}${linePart},title=${title}::${msg}\n`);
  }
}

export function runAction(env = process.env) {
  const workspace = env.GITHUB_WORKSPACE || process.cwd();
  const inputPath = getInput('path', env) || '.';
  const targetDir = path.isAbsolute(inputPath)
    ? inputPath
    : path.resolve(workspace, inputPath);

  const failOn = getInput('fail-on', env) || 'error';
  const strict = parseBool(getInput('strict', env), false);
  const denyLicenses = getInput('deny-licenses', env);
  const configPath = getInput('config', env);
  const sbomFormat = (getInput('sbom-format', env) || 'cyclonedx').toLowerCase();
  const sbomFileInput = getInput('sbom-file', env);
  const sarifFileInput = getInput('sarif-file', env);
  const csvFileInput = getInput('csv-file', env);
  const writeSummary = parseBool(getInput('write-summary', env), true);

  if (sbomFormat !== 'cyclonedx' && sbomFormat !== 'spdx') {
    throw new Error(`Invalid sbom-format '${sbomFormat}'. Expected 'cyclonedx' or 'spdx'.`);
  }

  const config = resolveConfig({
    rootDir: targetDir,
    configPath,
    overrides: {
      failOn,
      strict,
      denyLicenses: denyLicenses || undefined,
    },
  });

  const scanResult = scanProject(targetDir, config);
  const report = runPolicyGate(scanResult, config);

  let writtenSbomPath = '';
  if (sbomFileInput) {
    writtenSbomPath = path.isAbsolute(sbomFileInput)
      ? sbomFileInput
      : path.resolve(workspace, sbomFileInput);
    fs.mkdirSync(path.dirname(writtenSbomPath), { recursive: true });
    const sbom = sbomFormat === 'spdx'
      ? generateSpdx(scanResult)
      : generateCycloneDx(scanResult);
    fs.writeFileSync(writtenSbomPath, `${JSON.stringify(sbom, null, 2)}\n`, 'utf8');
  }

  let writtenSarifPath = '';
  if (sarifFileInput) {
    writtenSarifPath = path.isAbsolute(sarifFileInput)
      ? sarifFileInput
      : path.resolve(workspace, sarifFileInput);
    fs.mkdirSync(path.dirname(writtenSarifPath), { recursive: true });
    fs.writeFileSync(writtenSarifPath, formatSarif(report), 'utf8');
  }

  if (csvFileInput) {
    const writtenCsvPath = path.isAbsolute(csvFileInput)
      ? csvFileInput
      : path.resolve(workspace, csvFileInput);
    fs.mkdirSync(path.dirname(writtenCsvPath), { recursive: true });
    fs.writeFileSync(writtenCsvPath, formatCsv(report), 'utf8');
  }

  const markdown = formatMarkdown(report);
  if (writeSummary && env.GITHUB_STEP_SUMMARY) {
    fs.mkdirSync(path.dirname(path.resolve(env.GITHUB_STEP_SUMMARY)), { recursive: true });
    fs.appendFileSync(env.GITHUB_STEP_SUMMARY, `${markdown}\n`, 'utf8');
  }

  appendOutput(env.GITHUB_OUTPUT, {
    status: report.status,
    'cra-score': report.craScore,
    'component-count': report.counts.components,
    errors: report.counts.errors,
    warnings: report.counts.warnings,
    'sbom-file': writtenSbomPath ? path.relative(workspace, writtenSbomPath).replace(/\\/g, '/') : '',
    'sarif-file': writtenSarifPath ? path.relative(workspace, writtenSarifPath).replace(/\\/g, '/') : '',
  });

  emitAnnotations(report.findings);
  process.stdout.write(
    `EU CRA Supply Gate ${report.status.toUpperCase()}: craScore=${report.craScore}/100, ${report.counts.components} component(s), ${report.counts.errors} error(s), ${report.counts.warnings} warning(s).\n`,
  );

  return report;
}

const isMainModule =
  Boolean(process.argv[1]) &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMainModule) {
  try {
    const report = runAction(process.env);
    process.exitCode = report.failed ? 1 : 0;
  } catch (err) {
    process.stdout.write(`::error::EU CRA Supply Gate failed: ${escapeGitHubAnnotationValue(err.message)}\n`);
    process.exitCode = 2;
  }
}
