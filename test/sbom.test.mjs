import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  auditCraCompleteness,
  generateCycloneDx,
  generateSpdx,
} from '../src/index.js';

function makeScanFixture(overrides = {}) {
  return {
    manifestSummarySha256: 'a'.repeat(64),
    manifestSummarySha512: 'b'.repeat(128),
    project: {
      name: 'demo-service',
      version: '1.2.3',
      license: 'MIT',
      supplier: 'DataDock Labs',
    },
    components: [
      {
        name: 'zod',
        version: '3.23.8',
        ecosystem: 'npm',
        purl: 'pkg:npm/zod@3.23.8',
        license: 'MIT',
        hashes: [{ alg: 'SHA-512', content: 'c'.repeat(128) }],
        hashSource: 'lockfile-integrity',
        pinned: true,
        sourceFile: 'package-lock.json',
        sourceFileSha256: 'd'.repeat(64),
        sourceFileSha512: 'e'.repeat(128),
        line: 10,
        sourceUrl: 'https://registry.npmjs.org/zod/-/zod-3.23.8.tgz',
        supplier: 'Colin McDonnell',
      },
      {
        name: 'serde',
        version: '1.0.203',
        ecosystem: 'cargo',
        purl: 'pkg:cargo/serde@1.0.203',
        license: 'MIT OR Apache-2.0',
        hashes: [],
        hashSource: '',
        pinned: true,
        sourceFile: 'Cargo.lock',
        sourceFileSha256: 'f'.repeat(64),
        sourceFileSha512: '1'.repeat(128),
        line: 3,
        sourceUrl: '',
        supplier: '',
      },
    ],
    ...overrides,
  };
}

describe('SBOM Generators & EU CRA Completeness Audit', () => {
  it('generates valid CycloneDX 1.6 JSON with deterministic serialNumber, purl, licenses, and SHA-512 hashes', () => {
    const fixture = makeScanFixture();
    const cdx1 = generateCycloneDx(fixture);
    const cdx2 = generateCycloneDx({ ...fixture, components: [...fixture.components].reverse() });

    assert.equal(cdx1.bomFormat, 'CycloneDX');
    assert.equal(cdx1.specVersion, '1.6');
    assert.match(cdx1.serialNumber, /^urn:uuid:[0-9a-f-]{36}$/);
    assert.deepEqual(cdx1, cdx2, 'CycloneDX output must be byte-deterministic regardless of input order');

    assert.equal(cdx1.metadata.component.name, 'demo-service');
    assert.equal(cdx1.metadata.component.supplier.name, 'DataDock Labs');
    assert.ok(cdx1.metadata.component.hashes.some((h) => h.alg === 'SHA-256' && h.content === 'a'.repeat(64)));
    assert.ok(cdx1.metadata.component.hashes.some((h) => h.alg === 'SHA-512'));

    assert.equal(cdx1.components.length, 2);
    const zod = cdx1.components.find((c) => c.name === 'zod');
    assert.equal(zod.purl, 'pkg:npm/zod@3.23.8');
    assert.deepEqual(zod.licenses, [{ expression: 'MIT' }]);
    assert.equal(zod.hashes[0].alg, 'SHA-512');
    assert.equal(zod.hashes[0].content, 'c'.repeat(128));
    assert.ok(zod.properties.some((p) => p.name === 'datadock:hash-source' && p.value === 'lockfile-integrity'));

    const serde = cdx1.components.find((c) => c.name === 'serde');
    assert.ok(serde.hashes.some((h) => h.alg === 'SHA-512' && h.content === '1'.repeat(128)));
    assert.ok(serde.properties.some((p) => p.name === 'datadock:hash-source' && p.value === 'source-file-sha512'));
  });

  it('includes EU CRA regulation and BSI TR-03183-2 metadata properties in CycloneDX', () => {
    const cdx = generateCycloneDx(makeScanFixture());
    const props = new Map(cdx.metadata.properties.map((p) => [p.name, p.value]));
    assert.equal(props.get('eu.cra.regulation'), 'Regulation (EU) 2024/2847');
    assert.equal(props.get('bsi.tr'), 'BSI TR-03183-2');
    assert.equal(props.get('datadock:manifest-summary-sha256'), 'a'.repeat(64));
  });

  it('generates valid SPDX 2.3 JSON with SPDXID, licenseDeclared, externalRefs purl, and relationships', () => {
    const spdx = generateSpdx(makeScanFixture());
    assert.equal(spdx.spdxVersion, 'SPDX-2.3');
    assert.equal(spdx.dataLicense, 'CC0-1.0');
    assert.equal(spdx.SPDXID, 'SPDXRef-DOCUMENT');
    assert.ok(spdx.documentNamespace.includes('demo-service'));
    assert.equal(spdx.packages.length, 3); // root + 2 deps
    assert.equal(spdx.relationships.length, 3); // 1 DESCRIBES + 2 DEPENDS_ON

    const zodPkg = spdx.packages.find((p) => p.name === 'zod');
    assert.equal(zodPkg.licenseDeclared, 'MIT');
    assert.equal(zodPkg.externalRefs[0].referenceCategory, 'PACKAGE-MANAGER');
    assert.equal(zodPkg.externalRefs[0].referenceType, 'purl');
    assert.equal(zodPkg.externalRefs[0].referenceLocator, 'pkg:npm/zod@3.23.8');
    assert.ok(zodPkg.checksums.some((c) => c.algorithm === 'SHA512'));
  });

  it('deduplicates SPDXID when two components share name and version across files', () => {
    const dup = makeScanFixture({
      components: [
        { ...makeScanFixture().components[0], sourceFile: 'a/package-lock.json' },
        { ...makeScanFixture().components[0], sourceFile: 'b/package-lock.json' },
      ],
    });
    const spdx = generateSpdx(dup);
    const ids = spdx.packages.map((p) => p.SPDXID);
    assert.equal(new Set(ids).size, ids.length, 'SPDXID values must be unique');
  });

  it('scores 100/100 when root metadata and all components have version, purl, license, and hash', () => {
    const fixture = makeScanFixture({
      components: [makeScanFixture().components[0]],
    });
    const audit = auditCraCompleteness(fixture);
    assert.equal(audit.score, 100);
    assert.equal(audit.issues.length, 0);
    assert.deepEqual(audit.rootMissing, []);
  });

  it('reports CRA_MISSING_METADATA and CRA_UNDECLARED_LICENSE when fields are missing', () => {
    const fixture = makeScanFixture({
      project: { name: 'incomplete', version: '', license: '', supplier: '' },
      manifestSummarySha256: '',
      components: [
        {
          name: 'mystery-pkg',
          version: 'unknown',
          ecosystem: 'npm',
          purl: '',
          license: '',
          hashes: [],
          sourceFile: 'package.json',
          line: 5,
        },
      ],
    });
    const audit = auditCraCompleteness(fixture);
    assert.equal(audit.score, 0);
    assert.ok(audit.issues.some((i) => i.code === 'CRA_MISSING_METADATA' && i.field === 'version'));
    assert.ok(audit.issues.some((i) => i.code === 'CRA_MISSING_METADATA' && i.field === 'purl'));
    assert.ok(audit.issues.some((i) => i.code === 'CRA_UNDECLARED_LICENSE' && i.field === 'license'));
    assert.equal(audit.rootMissing.length, 4);
  });

  it('scores 100/100 for zero-dependency project with complete root metadata', () => {
    const fixture = makeScanFixture({ components: [] });
    const audit = auditCraCompleteness(fixture);
    assert.equal(audit.score, 100);
  });
});
