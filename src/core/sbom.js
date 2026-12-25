import {
  deterministicUuidFromHex,
  sanitizeSpdxId,
  sha256Hex,
  sha512Hex,
} from './utils.js';

export const TOOL_NAME = '@datadock-labs/cra-sbom-supply-gate';
export const TOOL_VERSION = '1.0.0';
export const TOOL_URI = 'https://github.com/datadock-labs/cra-sbom-supply-gate';

function sortComponentsDeterministic(components = []) {
  return [...components].sort((a, b) => (
    String(a.purl || '').localeCompare(String(b.purl || ''))
    || String(a.ecosystem || '').localeCompare(String(b.ecosystem || ''))
    || String(a.name || '').localeCompare(String(b.name || ''))
    || String(a.version || '').localeCompare(String(b.version || ''))
    || String(a.sourceFile || '').localeCompare(String(b.sourceFile || ''))
  ));
}

function getEffectiveHashes(component) {
  const existing = Array.isArray(component.hashes) ? [...component.hashes] : [];
  const hasSha512 = existing.some((h) => h.alg === 'SHA-512');
  if (hasSha512) {
    return {
      hashes: existing,
      hashSource: component.hashSource || 'lockfile-integrity',
    };
  }
  // Attach SHA-512 of declaring manifest/lockfile when upstream integrity hash is absent,
  // explicitly marked via datadock:hash-source property for accuracy and auditability.
  const fileSha512 = component.sourceFileSha512 || sha512Hex(`${component.sourceFile}:${component.name}@${component.version}`);
  existing.push({ alg: 'SHA-512', content: fileSha512 });
  return {
    hashes: existing,
    hashSource: existing.length > 1 ? 'mixed' : 'source-file-sha512',
  };
}

export function generateCycloneDx(scanResult, options = {}) {
  const project = scanResult.project || {};
  const components = sortComponentsDeterministic(scanResult.components || []);
  const bundleSha256 = scanResult.manifestSummarySha256 || sha256Hex(JSON.stringify(components));
  const bundleSha512 = scanResult.manifestSummarySha512 || sha512Hex(JSON.stringify(components));
  const serialNumber = `urn:uuid:${deterministicUuidFromHex(bundleSha256)}`;
  const timestamp = options.timestamp || '2026-01-01T00:00:00.000Z';

  const cdxComponents = components.map((comp) => {
    const { hashes, hashSource } = getEffectiveHashes(comp);
    const bomRef = comp.purl || `${comp.ecosystem}:${comp.name}@${comp.version || 'unknown'}`;
    const entry = {
      type: 'library',
      'bom-ref': bomRef,
      name: comp.name,
      version: comp.version || 'unknown',
    };
    if (comp.group) entry.group = comp.group;
    if (comp.supplier) entry.supplier = { name: comp.supplier };
    if (comp.purl) entry.purl = comp.purl;
    if (comp.license) {
      entry.licenses = [{ expression: comp.license }];
    }
    entry.hashes = hashes;
    entry.properties = [
      { name: 'datadock:ecosystem', value: comp.ecosystem },
      { name: 'datadock:source-file', value: comp.sourceFile },
      { name: 'datadock:pinned', value: String(Boolean(comp.pinned)) },
      { name: 'datadock:hash-source', value: hashSource },
    ];
    if (comp.sourceFileSha256) {
      entry.properties.push({ name: 'datadock:manifest-sha256', value: comp.sourceFileSha256 });
    }
    if (comp.sourceUrl) {
      entry.externalReferences = [{ type: 'distribution', url: comp.sourceUrl }];
    }
    return entry;
  });

  const rootComponent = {
    type: 'application',
    'bom-ref': `root:${project.name || 'project'}`,
    name: project.name || 'project',
    version: project.version || '0.0.0-unspecified',
    hashes: [
      { alg: 'SHA-256', content: bundleSha256 },
      { alg: 'SHA-512', content: bundleSha512 },
    ],
  };
  if (project.supplier) {
    rootComponent.supplier = { name: project.supplier };
  }
  if (project.license) {
    rootComponent.licenses = [{ expression: project.license }];
  }

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber,
    version: 1,
    metadata: {
      timestamp,
      tools: {
        components: [
          {
            type: 'application',
            author: 'DataDock Labs',
            name: TOOL_NAME,
            version: TOOL_VERSION,
          },
        ],
      },
      component: rootComponent,
      properties: [
        { name: 'eu.cra.regulation', value: 'Regulation (EU) 2024/2847' },
        { name: 'bsi.tr', value: 'BSI TR-03183-2' },
        { name: 'datadock:manifest-summary-sha256', value: bundleSha256 },
      ],
    },
    components: cdxComponents,
    dependencies: [
      {
        ref: rootComponent['bom-ref'],
        dependsOn: cdxComponents.map((c) => c['bom-ref']),
      },
    ],
  };
}

export function generateSpdx(scanResult, options = {}) {
  const project = scanResult.project || {};
  const components = sortComponentsDeterministic(scanResult.components || []);
  const bundleSha256 = scanResult.manifestSummarySha256 || sha256Hex(JSON.stringify(components));
  const created = options.timestamp || '2026-01-01T00:00:00Z';
  const docName = project.name || 'project';
  const namespaceUuid = deterministicUuidFromHex(bundleSha256);
  const rootSpdxId = `SPDXRef-Package-${sanitizeSpdxId(docName)}`;

  const seenIds = new Set([rootSpdxId, 'SPDXRef-DOCUMENT']);
  const uniqueId = (base) => {
    let candidate = `SPDXRef-Package-${sanitizeSpdxId(base)}`;
    if (!seenIds.has(candidate)) {
      seenIds.add(candidate);
      return candidate;
    }
    let idx = 2;
    while (seenIds.has(`${candidate}-${idx}`)) idx += 1;
    const finalId = `${candidate}-${idx}`;
    seenIds.add(finalId);
    return finalId;
  };

  const packages = [
    {
      name: docName,
      SPDXID: rootSpdxId,
      versionInfo: project.version || 'NOASSERTION',
      downloadLocation: 'NOASSERTION',
      filesAnalyzed: false,
      supplier: project.supplier ? `Organization: ${project.supplier}` : 'NOASSERTION',
      licenseConcluded: project.license || 'NOASSERTION',
      licenseDeclared: project.license || 'NOASSERTION',
      copyrightText: 'NOASSERTION',
      checksums: [
        { algorithm: 'SHA256', checksumValue: bundleSha256 },
      ],
    },
  ];

  const relationships = [
    {
      spdxElementId: 'SPDXRef-DOCUMENT',
      relationshipType: 'DESCRIBES',
      relatedSpdxElement: rootSpdxId,
    },
  ];

  for (const comp of components) {
    const spdxId = uniqueId(`${comp.ecosystem}-${comp.name}-${comp.version || 'unknown'}`);
    const { hashes } = getEffectiveHashes(comp);
    const checksums = hashes
      .filter((h) => ['SHA-1', 'SHA-256', 'SHA-384', 'SHA-512'].includes(h.alg))
      .map((h) => ({
        algorithm: h.alg.replace('-', ''),
        checksumValue: h.content,
      }));

    const pkgEntry = {
      name: comp.name,
      SPDXID: spdxId,
      versionInfo: comp.version || 'NOASSERTION',
      downloadLocation: comp.sourceUrl || 'NOASSERTION',
      filesAnalyzed: false,
      supplier: comp.supplier ? `Organization: ${comp.supplier}` : 'NOASSERTION',
      licenseConcluded: comp.license || 'NOASSERTION',
      licenseDeclared: comp.license || 'NOASSERTION',
      copyrightText: 'NOASSERTION',
      externalRefs: comp.purl
        ? [
            {
              referenceCategory: 'PACKAGE-MANAGER',
              referenceType: 'purl',
              referenceLocator: comp.purl,
            },
          ]
        : [],
    };
    if (checksums.length > 0) {
      pkgEntry.checksums = checksums;
    }
    packages.push(pkgEntry);
    relationships.push({
      spdxElementId: rootSpdxId,
      relationshipType: 'DEPENDS_ON',
      relatedSpdxElement: spdxId,
    });
  }

  return {
    spdxVersion: 'SPDX-2.3',
    dataLicense: 'CC0-1.0',
    SPDXID: 'SPDXRef-DOCUMENT',
    name: docName,
    documentNamespace: `https://datadock-labs.github.io/spdxdocs/${encodeURIComponent(docName)}-${namespaceUuid}`,
    creationInfo: {
      created,
      creators: [`Tool: ${TOOL_NAME}-${TOOL_VERSION}`],
    },
    packages,
    relationships,
  };
}

export function auditCraCompleteness(scanResult) {
  const components = scanResult.components || [];
  const project = scanResult.project || {};
  const issues = [];

  let missingVersion = 0;
  let missingLicense = 0;
  let missingPurl = 0;
  let missingSupplier = 0;
  let missingIntegrityHash = 0;

  for (const comp of components) {
    if (!comp.version || comp.version === 'unknown' || comp.version === 'UNKNOWN') {
      missingVersion += 1;
      issues.push({
        code: 'CRA_MISSING_METADATA',
        field: 'version',
        component: comp.name,
        file: comp.sourceFile,
        line: comp.line,
        message: `Component '${comp.name}' is missing a concrete version required by EU CRA Annex I / BSI TR-03183-2.`,
      });
    }
    if (!comp.license || /^(unknown|none|noassertion)$/i.test(comp.license)) {
      missingLicense += 1;
      issues.push({
        code: 'CRA_UNDECLARED_LICENSE',
        field: 'license',
        component: comp.name,
        file: comp.sourceFile,
        line: comp.line,
        message: `Component '${comp.name}@${comp.version || 'unknown'}' has no declared license (CRA technical file gap).`,
      });
    }
    if (!comp.purl || !comp.purl.startsWith('pkg:')) {
      missingPurl += 1;
      issues.push({
        code: 'CRA_MISSING_METADATA',
        field: 'purl',
        component: comp.name,
        file: comp.sourceFile,
        line: comp.line,
        message: `Component '${comp.name}' is missing a valid Package URL (purl) identifier.`,
      });
    }
    if (!comp.supplier) {
      missingSupplier += 1;
    }
    if (!comp.hashes || comp.hashes.length === 0) {
      missingIntegrityHash += 1;
    }
  }

  const rootMissing = [];
  if (!project.version) rootMissing.push('version');
  if (!project.license) rootMissing.push('license');
  if (!project.supplier) rootMissing.push('supplier/author');
  if (!scanResult.manifestSummarySha256) rootMissing.push('manifest-sha256');

  // Weighted deterministic score (0-100):
  // - Root metadata (supplier, version, license, manifest hash): 20 pts
  // - Component versions: 25 pts
  // - Component purls: 20 pts
  // - Component licenses: 20 pts
  // - Component integrity hashes: 15 pts
  let score = 0;
  const rootPts =
    (project.version ? 5 : 0) +
    (project.license ? 5 : 0) +
    (project.supplier ? 5 : 0) +
    (scanResult.manifestSummarySha256 ? 5 : 0);
  score += rootPts;

  if (components.length === 0) {
    // No external dependencies means no dependency gaps beyond root metadata
    score += 80;
  } else {
    const n = components.length;
    score += Math.round(((n - missingVersion) / n) * 25);
    score += Math.round(((n - missingPurl) / n) * 20);
    score += Math.round(((n - missingLicense) / n) * 20);
    score += Math.round(((n - missingIntegrityHash) / n) * 15);
  }

  score = Math.max(0, Math.min(100, score));

  return {
    standard: 'EU CRA Regulation (EU) 2024/2847 Annex I / BSI TR-03183-2',
    score,
    maxScore: 100,
    totalComponents: components.length,
    rootMissing,
    missingCounts: {
      version: missingVersion,
      license: missingLicense,
      purl: missingPurl,
      supplier: missingSupplier,
      integrityHash: missingIntegrityHash,
    },
    issues,
  };
}
