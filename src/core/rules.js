import {
  KNOWN_SAFE_ALLOWLIST,
  KNOWN_TYPOSQUATS,
  POPULAR_PACKAGES,
  SLOPSQUAT_PATTERNS,
} from './popular-packages.js';
import {
  extractLicenseIds,
  isDamerauTransposition,
  levenshtein,
  licenseMatchesPattern,
} from './utils.js';

const RULE_HELP_BASE = 'https://github.com/datadock-labs/cra-sbom-supply-gate#rules';

const SHORTENER_HOSTS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'is.gd',
  'goo.gl',
  'rb.gy',
  'ow.ly',
  'buff.ly',
  'shorturl.at',
]);

const TRUSTED_TARBALL_HOSTS = new Set([
  'registry.npmjs.org',
  'files.pythonhosted.org',
  'pypi.org',
  'crates.io',
  'static.crates.io',
  'proxy.golang.org',
  'repo.maven.apache.org',
  'repo1.maven.org',
  'plugins.gradle.org',
]);

const DANGEROUS_SCRIPT_PATTERNS = [
  { label: 'curl download/exec', re: /\bcurl\b/i },
  { label: 'wget download/exec', re: /\bwget\b/i },
  { label: 'PowerShell execution', re: /\b(?:powershell|pwsh)(?:\.exe)?\b/i },
  { label: 'bash -c inline shell', re: /\bbash\s+-c\b/i },
  { label: 'sh -c inline shell', re: /\bsh\s+-c\b/i },
  { label: 'cmd /c inline shell', re: /\bcmd(?:\.exe)?\s+\/c\b/i },
  { label: 'dynamic eval()', re: /\beval\s*\(|\beval\s+["'$]/i },
  { label: 'base64 decode pipe', re: /\bbase64\s+(?:-d|--decode)\b.*\|\s*(?:sh|bash|node|python)/i },
  { label: 'node inline network/exec', re: /\bnode\s+-e\b.*(?:http|https|child_process|exec|spawn)/i },
];

function evaluateCopyleftLicense(context) {
  const findings = [];
  const denyList = context.config.denyLicenses || [];
  const warnList = context.config.warnLicenses || [];
  const allowList = context.config.allowLicenses || [];

  for (const comp of context.components) {
    if (!comp.license) continue;
    const ids = extractLicenseIds(comp.license);
    if (ids.length === 0) continue;

    // If explicitly allowlisted, skip copyleft denial
    if (allowList.length > 0 && ids.every((id) => allowList.some((p) => licenseMatchesPattern(id, p)))) {
      continue;
    }

    const deniedHit = ids.find((id) => denyList.some((pat) => licenseMatchesPattern(id, pat)));
    if (deniedHit) {
      findings.push({
        ruleId: 'COPYLEFT_LICENSE_DENIED',
        severity: 'error',
        file: comp.sourceFile,
        line: comp.line,
        component: `${comp.name}@${comp.version}`,
        message: `Component '${comp.name}@${comp.version}' uses denied copyleft/restricted license '${deniedHit}' (declared: '${comp.license}').`,
        remediation: `Replace '${comp.name}' with a permissively licensed alternative or explicitly approve '${deniedHit}' in .cra-policy.json allowLicenses.`,
      });
      continue;
    }

    const warnHit = ids.find((id) => warnList.some((pat) => licenseMatchesPattern(id, pat)));
    if (warnHit) {
      findings.push({
        ruleId: 'COPYLEFT_LICENSE_DENIED',
        severity: 'warning',
        file: comp.sourceFile,
        line: comp.line,
        component: `${comp.name}@${comp.version}`,
        message: `Component '${comp.name}@${comp.version}' uses non-standard license '${warnHit}' which requires legal review.`,
        remediation: `Verify license obligations for '${warnHit}' or replace with MIT/Apache-2.0/BSD-3-Clause equivalent.`,
      });
    }
  }

  return findings;
}

function evaluateUndeclaredLicense(context) {
  const findings = [];
  for (const comp of context.components) {
    const lic = String(comp.license || '').trim();
    if (!lic || /^(unknown|none|noassertion|unlicensed)$/i.test(lic)) {
      findings.push({
        ruleId: 'UNDECLARED_OR_UNKNOWN_LICENSE',
        severity: 'warning',
        file: comp.sourceFile,
        line: comp.line,
        component: `${comp.name}@${comp.version}`,
        message: `Component '${comp.name}@${comp.version}' (${comp.ecosystem}) has an undeclared or UNKNOWN license.`,
        remediation: `Declare/verify the upstream SPDX license for '${comp.name}' to satisfy EU CRA SBOM requirements.`,
      });
    }
  }
  return findings;
}

function evaluateUnpinnedDependency(context) {
  if (context.config.allowUnpinned) return [];
  const findings = [];
  for (const comp of context.components) {
    if (comp.pinned) continue;
    findings.push({
      ruleId: 'UNPINNED_DEPENDENCY',
      severity: 'warning',
      file: comp.sourceFile,
      line: comp.line,
      component: `${comp.name}@${comp.version}`,
      message: `Unpinned dependency '${comp.name}' uses non-deterministic spec '${comp.rawSpec || comp.version}'.`,
      remediation: `Pin '${comp.name}' to an exact version or commit SHA and commit the lockfile.`,
    });
  }
  return findings;
}

function detectSlopsquat(comp) {
  const rawName = String(comp.name || '').trim();
  if (!rawName) return null;

  // Strip npm scope for comparison when relevant
  const baseName = rawName.includes('/') && comp.ecosystem === 'npm'
    ? rawName.split('/').pop()
    : rawName;
  const lowerFull = rawName.toLowerCase();
  const lowerBase = baseName.toLowerCase();

  // 1. Placeholder / AI-hallucinated naming patterns
  for (const re of SLOPSQUAT_PATTERNS) {
    if (re.test(lowerBase) || re.test(lowerFull)) {
      return {
        reason: `matches known AI-slopsquatting/placeholder pattern (${re.source})`,
        target: null,
      };
    }
  }

  // 2. Explicit known typosquats
  const explicitTarget = KNOWN_TYPOSQUATS.get(lowerBase) || KNOWN_TYPOSQUATS.get(lowerFull);
  if (explicitTarget && lowerBase !== explicitTarget && lowerFull !== explicitTarget) {
    return {
      reason: `matches known typosquat/slopsquat of popular package '${explicitTarget}'`,
      target: explicitTarget,
    };
  }

  // 3. Exact match against popular list or explicit safe allowlist => NEVER flag
  const popularList = POPULAR_PACKAGES[comp.ecosystem] || [];
  const popularLowerSet = new Set(popularList.map((p) => p.toLowerCase()));
  if (popularLowerSet.has(lowerFull) || popularLowerSet.has(lowerBase)) return null;
  if (KNOWN_SAFE_ALLOWLIST.has(lowerBase) || KNOWN_SAFE_ALLOWLIST.has(lowerFull)) return null;

  // 4. Deterministic Levenshtein distance <= 1 (or Damerau transposition) against popular packages
  // Skip very short names (<= 3 chars) to prevent noisy false positives.
  if (lowerBase.length < 4) return null;

  for (const pop of popularList) {
    const popLower = pop.toLowerCase();
    // Skip Go module paths comparing only full path
    const candidate = comp.ecosystem === 'golang' ? lowerFull : lowerBase;
    if (candidate === popLower) return null;
    if (Math.abs(candidate.length - popLower.length) > 1) continue;
    if (popLower.length < 4) continue;

    const dist = levenshtein(candidate, popLower);
    if (dist === 1) {
      // Avoid flagging normal prefix/suffix variants like "react-router" or "colors-cli"
      return {
        reason: `Levenshtein distance 1 from popular ${comp.ecosystem} package '${pop}'`,
        target: pop,
      };
    }
    if (dist === 2 && isDamerauTransposition(candidate, popLower)) {
      return {
        reason: `adjacent character transposition of popular ${comp.ecosystem} package '${pop}'`,
        target: pop,
      };
    }
  }

  return null;
}

function evaluateAiSlopsquatting(context) {
  const findings = [];
  for (const comp of context.components) {
    const hit = detectSlopsquat(comp);
    if (!hit) continue;
    findings.push({
      ruleId: 'AI_SLOPSQUATTING_SUSPECT',
      severity: 'error',
      file: comp.sourceFile,
      line: comp.line,
      component: `${comp.name}@${comp.version}`,
      message: `Potential AI-slopsquatting or typosquat package '${comp.name}' (${comp.ecosystem}): ${hit.reason}.`,
      remediation: hit.target
        ? `Verify whether you intended '${hit.target}' and confirm package ownership/provenance before installing.`
        : `Verify that '${comp.name}' exists on the official registry and was not hallucinated by an AI coding assistant.`,
    });
  }
  return findings;
}

function evaluateInsecurePackageSource(context) {
  const findings = [];
  for (const comp of context.components) {
    const url = String(comp.sourceUrl || '').trim();
    if (!url) continue;

    const lower = url.toLowerCase();
    if (/^http:\/\//.test(lower)) {
      findings.push({
        ruleId: 'INSECURE_PACKAGE_SOURCE',
        severity: 'error',
        file: comp.sourceFile,
        line: comp.line,
        component: `${comp.name}@${comp.version}`,
        message: `Package '${comp.name}' is fetched over insecure plaintext HTTP: '${url}'.`,
        remediation: `Switch to HTTPS on an official package registry with integrity verification.`,
      });
      continue;
    }

    let parsed;
    try {
      const normalizedUrl = lower.startsWith('git+') ? url.slice(4) : url;
      parsed = new URL(normalizedUrl);
    } catch {
      continue;
    }

    const hostname = parsed.hostname.toLowerCase();
    const isIpv4 = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(hostname);
    const isIpv6 = hostname.startsWith('[') && hostname.endsWith(']');
    if (isIpv4 || isIpv6) {
      findings.push({
        ruleId: 'INSECURE_PACKAGE_SOURCE',
        severity: 'error',
        file: comp.sourceFile,
        line: comp.line,
        component: `${comp.name}@${comp.version}`,
        message: `Package '${comp.name}' is fetched directly from an IP address host '${hostname}'.`,
        remediation: `Host packages on a verified HTTPS registry with signed/hashed lockfile integrity.`,
      });
      continue;
    }

    if (SHORTENER_HOSTS.has(hostname)) {
      findings.push({
        ruleId: 'INSECURE_PACKAGE_SOURCE',
        severity: 'error',
        file: comp.sourceFile,
        line: comp.line,
        component: `${comp.name}@${comp.version}`,
        message: `Package '${comp.name}' references a URL shortener '${hostname}' ('${url}').`,
        remediation: `Replace the shortened URL with a pinned official registry version.`,
      });
      continue;
    }

    if (/\.(?:tgz|tar\.gz|zip|whl)$/i.test(parsed.pathname) && !TRUSTED_TARBALL_HOSTS.has(hostname)) {
      findings.push({
        ruleId: 'INSECURE_PACKAGE_SOURCE',
        severity: 'error',
        file: comp.sourceFile,
        line: comp.line,
        component: `${comp.name}@${comp.version}`,
        message: `Package '${comp.name}' uses an unverified raw archive URL from untrusted host '${hostname}'.`,
        remediation: `Publish or mirror the package through a trusted registry and pin its SHA-512 integrity hash.`,
      });
    }
  }
  return findings;
}

function evaluateLifecycleInstallScripts(context) {
  const findings = [];
  for (const script of context.scripts || []) {
    const matched = DANGEROUS_SCRIPT_PATTERNS.filter((p) => p.re.test(script.command));
    if (matched.length === 0) continue;
    const labels = matched.map((m) => m.label).join(', ');
    findings.push({
      ruleId: 'LIFECYCLE_INSTALL_SCRIPT_RISK',
      severity: 'error',
      file: script.sourceFile,
      line: script.line || 1,
      component: script.packageName,
      message: `Suspicious '${script.hook}' lifecycle script in '${script.packageName}' detected (${labels}): ${script.command}`,
      remediation: `Remove remote download/shell execution from install lifecycle scripts and verify the script contents before running npm install.`,
    });
  }
  return findings;
}

function evaluateLockfileMissingOrMismatch(context) {
  const findings = [];
  const manifests = context.manifests || [];
  const byDir = new Map();

  for (const m of manifests) {
    const key = m.dir || '.';
    if (!byDir.has(key)) byDir.set(key, []);
    byDir.get(key).push(m);
  }

  for (const [dir, list] of byDir.entries()) {
    const pkgJson = list.find((m) => m.type === 'package.json');
    const pkgLock = list.find((m) => m.type === 'package-lock.json');

    if (pkgJson) {
      if (!pkgLock) {
        if ((pkgJson.declaredDeps || []).length > 0) {
          findings.push({
            ruleId: 'LOCKFILE_MISSING_OR_MISMATCH',
            severity: 'warning',
            file: pkgJson.file,
            line: 1,
            message: `Manifest '${pkgJson.file}' declares ${pkgJson.declaredDeps.length} dependency(ies) but no package-lock.json was found in '${dir}'.`,
            remediation: `Run 'npm install --package-lock-only' and commit package-lock.json for deterministic supply-chain builds.`,
          });
        }
      } else {
        const lockedNames = new Set((pkgLock.resolvedDeps || []).map((d) => d.name));
        for (const dep of pkgJson.declaredDeps || []) {
          if (!lockedNames.has(dep.name)) {
            findings.push({
              ruleId: 'LOCKFILE_MISSING_OR_MISMATCH',
              severity: 'warning',
              file: pkgJson.file,
              line: 1,
              message: `Declared dependency '${dep.name}' (${dep.version}) in '${pkgJson.file}' is missing from '${pkgLock.file}'.`,
              remediation: `Regenerate '${pkgLock.file}' so all manifest dependencies are locked and hashed.`,
            });
          }
        }
      }
    }

    const cargoToml = list.find((m) => m.type === 'Cargo.toml');
    const cargoLock = list.find((m) => m.type === 'Cargo.lock');
    if (cargoToml && !cargoLock && (cargoToml.declaredDeps || []).length > 0) {
      findings.push({
        ruleId: 'LOCKFILE_MISSING_OR_MISMATCH',
        severity: 'warning',
        file: cargoToml.file,
        line: 1,
        message: `Manifest '${cargoToml.file}' declares Cargo dependencies without a Cargo.lock in '${dir}'.`,
        remediation: `Run 'cargo generate-lockfile' and commit Cargo.lock.`,
      });
    }

    const gradleFile = list.find((m) => m.type === 'build.gradle' || m.type === 'build.gradle.kts');
    const gradleLock = list.find((m) => m.type === 'gradle.lockfile');
    if (gradleFile && !gradleLock && (gradleFile.declaredDeps || []).length > 0) {
      findings.push({
        ruleId: 'LOCKFILE_MISSING_OR_MISMATCH',
        severity: 'warning',
        file: gradleFile.file,
        line: 1,
        message: `Manifest '${gradleFile.file}' declares Gradle dependencies without a gradle.lockfile in '${dir}'.`,
        remediation: `Enable Gradle dependency locking and commit gradle.lockfile.`,
      });
    }
  }

  return findings;
}

function evaluateCraAnnexICompleteness(context) {
  const audit = context.craAudit;
  if (!audit) return [];
  const findings = [];

  if (audit.score < 100 && audit.issues.length > 0) {
    const sampleFields = [...new Set(audit.issues.map((i) => i.code))].join(', ');
    findings.push({
      ruleId: 'CRA_ANNEX_I_COMPLETENESS',
      severity: 'warning',
      file: context.manifests?.[0]?.file || '.',
      line: 1,
      message: `EU CRA Annex I / BSI TR-03183-2 readiness score is ${audit.score}/100 (${audit.issues.length} gap(s): ${sampleFields}).`,
      remediation: `Populate missing version, license, supplier, and lockfile integrity hash metadata before EU CRA technical file submission.`,
    });
  } else if (audit.rootMissing && audit.rootMissing.length > 0) {
    findings.push({
      ruleId: 'CRA_ANNEX_I_COMPLETENESS',
      severity: 'warning',
      file: context.manifests?.[0]?.file || '.',
      line: 1,
      message: `EU CRA Annex I / BSI TR-03183-2 readiness score is ${audit.score}/100 (missing root metadata: ${audit.rootMissing.join(', ')}).`,
      remediation: `Add ${audit.rootMissing.join(', ')} to your root manifest or .cra-policy.json.`,
    });
  }

  return findings;
}

export const ALL_RULES = [
  {
    id: 'COPYLEFT_LICENSE_DENIED',
    title: 'Copyleft & Restricted License Gate',
    defaultSeverity: 'error',
    category: 'license',
    description: 'Blocks strong copyleft and source-available licenses (GPL, AGPL, SSPL, BUSL, EUPL) and warns on WTFPL.',
    helpUri: `${RULE_HELP_BASE}#copyleft_license_denied`,
    evaluate: evaluateCopyleftLicense,
  },
  {
    id: 'UNDECLARED_OR_UNKNOWN_LICENSE',
    title: 'Undeclared or Unknown License',
    defaultSeverity: 'warning',
    category: 'license',
    description: 'Flags dependencies missing a declared SPDX license identifier required for compliance.',
    helpUri: `${RULE_HELP_BASE}#undeclared_or_unknown_license`,
    evaluate: evaluateUndeclaredLicense,
  },
  {
    id: 'UNPINNED_DEPENDENCY',
    title: 'Unpinned Dependency Version',
    defaultSeverity: 'warning',
    category: 'supply-chain',
    description: 'Flags mutable version specs (latest, *, ^, ~, >=, #main/#master, dynamic Gradle +).',
    helpUri: `${RULE_HELP_BASE}#unpinned_dependency`,
    evaluate: evaluateUnpinnedDependency,
  },
  {
    id: 'AI_SLOPSQUATTING_SUSPECT',
    title: 'AI Slopsquatting & Typosquatting Suspect',
    defaultSeverity: 'error',
    category: 'supply-chain',
    description: 'Detects likely AI-hallucinated or typosquatted package names via deterministic Levenshtein and pattern matching.',
    helpUri: `${RULE_HELP_BASE}#ai_slopsquatting_suspect`,
    evaluate: evaluateAiSlopsquatting,
  },
  {
    id: 'INSECURE_PACKAGE_SOURCE',
    title: 'Insecure Package Source URL',
    defaultSeverity: 'error',
    category: 'supply-chain',
    description: 'Flags plaintext HTTP, direct IP addresses, URL shorteners, and unverified raw archive URLs.',
    helpUri: `${RULE_HELP_BASE}#insecure_package_source`,
    evaluate: evaluateInsecurePackageSource,
  },
  {
    id: 'LIFECYCLE_INSTALL_SCRIPT_RISK',
    title: 'Risky Lifecycle Install Script',
    defaultSeverity: 'error',
    category: 'supply-chain',
    description: 'Flags preinstall/install/postinstall scripts invoking curl, wget, PowerShell, bash -c, or eval.',
    helpUri: `${RULE_HELP_BASE}#lifecycle_install_script_risk`,
    evaluate: evaluateLifecycleInstallScripts,
  },
  {
    id: 'LOCKFILE_MISSING_OR_MISMATCH',
    title: 'Lockfile Missing or Out of Sync',
    defaultSeverity: 'warning',
    category: 'integrity',
    description: 'Detects manifests without lockfiles or declared direct dependencies missing from the lockfile.',
    helpUri: `${RULE_HELP_BASE}#lockfile_missing_or_mismatch`,
    evaluate: evaluateLockfileMissingOrMismatch,
  },
  {
    id: 'CRA_ANNEX_I_COMPLETENESS',
    title: 'EU CRA Annex I Completeness Audit',
    defaultSeverity: 'warning',
    category: 'cra-compliance',
    description: 'Computes the EU CRA Annex I / BSI TR-03183-2 SBOM readiness score (0-100) and highlights missing metadata.',
    helpUri: `${RULE_HELP_BASE}#cra_annex_i_completeness`,
    evaluate: evaluateCraAnnexICompleteness,
  },
];
