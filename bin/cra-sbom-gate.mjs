#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import {
  ALL_RULES,
  ConfigError,
  TOOL_NAME,
  TOOL_VERSION,
  formatCsv,
  formatJson,
  formatMarkdown,
  formatSarif,
  generateCycloneDx,
  generateSpdx,
  resolveConfig,
  runPolicyGate,
  scanProject,
} from '../src/index.js';

const USAGE = `${TOOL_NAME} v${TOOL_VERSION}

Usage:
  cra-sbom-gate scan [dir] [options]
  cra-sbom-gate sbom [dir] [--format cyclonedx|spdx] [--output <file>] [--config <file>]
  cra-sbom-gate rules [--json]

Options:
  --config <file>          Path to .cra-policy.json config file
  --sbom-cyclonedx <file>  Write CycloneDX 1.6 JSON SBOM to file
  --sbom-spdx <file>       Write SPDX 2.3 JSON SBOM to file
  --format <fmt>           SBOM format for 'sbom' command: cyclonedx | spdx (default: cyclonedx)
  --output <file>          Write 'sbom' output to file instead of stdout
  --sarif <file>           Write SARIF 2.1.0 report to file
  --csv <file>             Write RFC 4180 CSV report to file
  --json                   Output deterministic JSON report to stdout
  --markdown               Output Markdown summary report to stdout
  --fail-on <level>        Failure threshold: error | warning | none (default: error)
  --strict                 Fail on warnings as well as errors
  --deny-licenses <list>   Comma-separated SPDX license patterns to deny
  --allow-licenses <list>  Comma-separated SPDX license patterns to allow
  --disable <r1,r2>        Comma-separated list of rule IDs to disable
  -h, --help               Show help
  -v, --version            Show version

Exit codes:
  0  Policy gate passed
  1  Policy violation exceeded failure threshold
  2  Usage, configuration, or runtime error
`;

class UsageError extends Error {
  constructor(message) {
    super(message);
    this.name = 'UsageError';
  }
}

function readFlagValue(argv, index, flagName) {
  const value = argv[index + 1];
  if (value === undefined || value.startsWith('--')) {
    throw new UsageError(`Missing value for option '${flagName}'.`);
  }
  return value;
}

function parseArgs(argv) {
  const opts = {
    command: null,
    targetPath: null,
    configPath: '',
    sbomCyclonedxFile: '',
    sbomSpdxFile: '',
    sbomFormat: 'cyclonedx',
    outputFile: '',
    sarifFile: '',
    csvFile: '',
    format: 'text',
    failOn: undefined,
    strict: undefined,
    denyLicenses: undefined,
    allowLicenses: undefined,
    disableRules: undefined,
    help: false,
    version: false,
  };

  const positionals = [];

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      opts.help = true;
    } else if (arg === '-v' || arg === '--version') {
      opts.version = true;
    } else if (arg === '--json') {
      opts.format = 'json';
    } else if (arg === '--markdown') {
      opts.format = 'markdown';
    } else if (arg === '--strict') {
      opts.strict = true;
    } else if (arg === '--config') {
      opts.configPath = readFlagValue(argv, i, '--config');
      i += 1;
    } else if (arg.startsWith('--config=')) {
      opts.configPath = arg.slice('--config='.length);
    } else if (arg === '--sbom-cyclonedx') {
      opts.sbomCyclonedxFile = readFlagValue(argv, i, '--sbom-cyclonedx');
      i += 1;
    } else if (arg.startsWith('--sbom-cyclonedx=')) {
      opts.sbomCyclonedxFile = arg.slice('--sbom-cyclonedx='.length);
    } else if (arg === '--sbom-spdx') {
      opts.sbomSpdxFile = readFlagValue(argv, i, '--sbom-spdx');
      i += 1;
    } else if (arg.startsWith('--sbom-spdx=')) {
      opts.sbomSpdxFile = arg.slice('--sbom-spdx='.length);
    } else if (arg === '--format') {
      opts.sbomFormat = readFlagValue(argv, i, '--format').toLowerCase();
      i += 1;
    } else if (arg.startsWith('--format=')) {
      opts.sbomFormat = arg.slice('--format='.length).toLowerCase();
    } else if (arg === '--output') {
      opts.outputFile = readFlagValue(argv, i, '--output');
      i += 1;
    } else if (arg.startsWith('--output=')) {
      opts.outputFile = arg.slice('--output='.length);
    } else if (arg === '--sarif') {
      opts.sarifFile = readFlagValue(argv, i, '--sarif');
      i += 1;
    } else if (arg.startsWith('--sarif=')) {
      opts.sarifFile = arg.slice('--sarif='.length);
    } else if (arg === '--csv') {
      opts.csvFile = readFlagValue(argv, i, '--csv');
      i += 1;
    } else if (arg.startsWith('--csv=')) {
      opts.csvFile = arg.slice('--csv='.length);
    } else if (arg === '--fail-on') {
      opts.failOn = readFlagValue(argv, i, '--fail-on');
      i += 1;
    } else if (arg.startsWith('--fail-on=')) {
      opts.failOn = arg.slice('--fail-on='.length);
    } else if (arg === '--deny-licenses') {
      opts.denyLicenses = readFlagValue(argv, i, '--deny-licenses');
      i += 1;
    } else if (arg.startsWith('--deny-licenses=')) {
      opts.denyLicenses = arg.slice('--deny-licenses='.length);
    } else if (arg === '--allow-licenses') {
      opts.allowLicenses = readFlagValue(argv, i, '--allow-licenses');
      i += 1;
    } else if (arg.startsWith('--allow-licenses=')) {
      opts.allowLicenses = arg.slice('--allow-licenses='.length);
    } else if (arg === '--disable') {
      opts.disableRules = readFlagValue(argv, i, '--disable');
      i += 1;
    } else if (arg.startsWith('--disable=')) {
      opts.disableRules = arg.slice('--disable='.length);
    } else if (arg.startsWith('-')) {
      throw new UsageError(`Unknown option: '${arg}'. Run with --help for usage.`);
    } else {
      positionals.push(arg);
    }
  }

  if (positionals.length > 0) {
    const first = positionals[0];
    if (first === 'scan' || first === 'sbom' || first === 'rules') {
      opts.command = first;
      if (positionals[1] && !opts.targetPath) {
        opts.targetPath = positionals[1];
      }
      if (positionals.length > 2) {
        throw new UsageError(`Unexpected extra argument: '${positionals[2]}'.`);
      }
    } else {
      throw new UsageError(`Unknown command: '${first}'. Expected scan, sbom, or rules.`);
    }
  }

  return opts;
}

function writeFileEnsuringDir(filePath, content) {
  const resolved = path.resolve(filePath);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  fs.writeFileSync(resolved, content, 'utf8');
  return resolved;
}

function formatTextReport(report) {
  const lines = [];
  const counts = report.counts;
  lines.push(
    `EU CRA Supply Gate ${report.status.toUpperCase()} | craScore=${report.craScore}/100 | components=${counts.components} | errors=${counts.errors} | warnings=${counts.warnings} | ${report.durationMs}ms`,
  );

  if (report.findings.length === 0) {
    lines.push('No policy violations found.');
    return `${lines.join('\n')}\n`;
  }

  lines.push('');
  for (const f of report.findings) {
    const tag = f.severity === 'error' ? 'ERROR' : 'WARN ';
    lines.push(`[${tag}] ${f.ruleId} ${f.file}:${f.line} — ${f.message}`);
    if (f.remediation) {
      lines.push(`        fix: ${f.remediation}`);
    }
  }
  return `${lines.join('\n')}\n`;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));

  if (opts.help) {
    process.stdout.write(USAGE);
    process.exitCode = 0;
    return;
  }

  if (opts.version) {
    process.stdout.write(`${TOOL_VERSION}\n`);
    process.exitCode = 0;
    return;
  }

  const command = opts.command || 'scan';

  if (command === 'rules') {
    const list = ALL_RULES.map((rule) => ({
      id: rule.id,
      title: rule.title,
      defaultSeverity: rule.defaultSeverity,
      category: rule.category,
      description: rule.description,
    }));
    if (opts.format === 'json') {
      process.stdout.write(`${JSON.stringify(list, null, 2)}\n`);
    } else {
      for (const r of list) {
        process.stdout.write(
          `${r.id} (${r.defaultSeverity}, ${r.category}) — ${r.title}\n  ${r.description}\n`,
        );
      }
    }
    process.exitCode = 0;
    return;
  }

  const rootDir = path.resolve(opts.targetPath || '.');
  const config = resolveConfig({
    rootDir,
    configPath: opts.configPath,
    overrides: {
      failOn: opts.failOn,
      strict: opts.strict,
      denyLicenses: opts.denyLicenses,
      allowLicenses: opts.allowLicenses,
      disableRules: opts.disableRules,
    },
  });

  const scanResult = scanProject(rootDir, config);

  if (command === 'sbom') {
    if (opts.sbomFormat !== 'cyclonedx' && opts.sbomFormat !== 'spdx') {
      throw new UsageError(
        `Invalid SBOM format '${opts.sbomFormat}'. Expected 'cyclonedx' or 'spdx'.`,
      );
    }
    const sbom = opts.sbomFormat === 'spdx'
      ? generateSpdx(scanResult)
      : generateCycloneDx(scanResult);
    const json = `${JSON.stringify(sbom, null, 2)}\n`;
    if (opts.outputFile) {
      writeFileEnsuringDir(opts.outputFile, json);
    } else {
      process.stdout.write(json);
    }
    process.exitCode = 0;
    return;
  }

  const report = runPolicyGate(scanResult, config);

  if (opts.sbomCyclonedxFile) {
    writeFileEnsuringDir(
      opts.sbomCyclonedxFile,
      `${JSON.stringify(generateCycloneDx(scanResult), null, 2)}\n`,
    );
  }
  if (opts.sbomSpdxFile) {
    writeFileEnsuringDir(
      opts.sbomSpdxFile,
      `${JSON.stringify(generateSpdx(scanResult), null, 2)}\n`,
    );
  }
  if (opts.sarifFile) {
    writeFileEnsuringDir(opts.sarifFile, formatSarif(report));
  }
  if (opts.csvFile) {
    writeFileEnsuringDir(opts.csvFile, formatCsv(report));
  }

  if (opts.format === 'json') {
    process.stdout.write(formatJson(report));
  } else if (opts.format === 'markdown') {
    process.stdout.write(formatMarkdown(report));
  } else {
    process.stdout.write(formatTextReport(report));
  }

  process.exitCode = report.failed ? 1 : 0;
}

try {
  main();
} catch (err) {
  if (err instanceof UsageError || err instanceof ConfigError) {
    process.stderr.write(`Error: ${err.message}\n`);
    process.exitCode = 2;
  } else {
    process.stderr.write(`Error: ${err.message}\n`);
    process.exitCode = 2;
  }
}
