import fs from 'node:fs';
import path from 'node:path';
import {
  buildPurl,
  getBasename,
  getDirname,
  getLineNumber,
  integrityToHashObject,
  isIgnoredPath,
  sha256Hex,
  sha512Hex,
  toPosixPath,
} from './utils.js';

const MANIFEST_BASENAMES = new Set([
  'package.json',
  'package-lock.json',
  'requirements.txt',
  'pyproject.toml',
  'go.mod',
  'cargo.lock',
  'cargo.toml',
  'pom.xml',
  'build.gradle',
  'build.gradle.kts',
  'gradle.lockfile',
]);

function isRequirementsFile(basename) {
  const lower = basename.toLowerCase();
  return lower === 'requirements.txt' || /^requirements[-_][a-z0-9._-]+\.txt$/.test(lower);
}

function findLineForText(content, needle, startIndex = 0) {
  if (!content || !needle) return 1;
  const idx = content.indexOf(needle, startIndex);
  if (idx === -1) return 1;
  return getLineNumber(content, idx);
}

function isPinnedNpmSpec(spec) {
  const raw = String(spec || '').trim();
  if (!raw) return false;
  if (/^(latest|next|canary|beta|alpha|\*|x)$/i.test(raw)) return false;
  if (/^[\^~><=]/.test(raw) && !/^==?\d/.test(raw)) {
    if (raw.startsWith('=') && /^\d+\.\d+\.\d+/.test(raw.slice(1).trim())) return true;
    return false;
  }
  if (/\s\|\|\s/.test(raw) || /\s-\s/.test(raw) || /\*/.test(raw) || /\.(x|X)\b/.test(raw)) {
    return false;
  }
  if (/^(?:git\+|https?:\/\/|github:|gitlab:|bitbucket:)/i.test(raw)) {
    if (/#(?:main|master|head|latest)$/i.test(raw)) return false;
    if (/^http:\/\//i.test(raw)) return false;
    return /#[0-9a-f]{7,40}$/i.test(raw);
  }
  return true;
}

function normalizeLicense(value) {
  if (!value) return '';
  if (typeof value === 'string') return value.trim();
  if (typeof value === 'object') {
    if (typeof value.type === 'string') return value.type.trim();
    if (typeof value.text === 'string') return value.text.trim();
    if (typeof value.name === 'string') return value.name.trim();
  }
  return '';
}

function normalizeAuthor(author) {
  if (!author) return '';
  if (typeof author === 'string') return author.trim();
  if (typeof author === 'object') {
    return String(author.name || author.organization || '').trim();
  }
  if (Array.isArray(author) && author.length > 0) {
    return normalizeAuthor(author[0]);
  }
  return '';
}

function extractPackageNameFromLockKey(key) {
  const normalized = toPosixPath(key);
  const idx = normalized.lastIndexOf('node_modules/');
  if (idx === -1) return normalized;
  return normalized.slice(idx + 'node_modules/'.length);
}

export function parsePackageJson(content, sourceFile, fileHashes) {
  let pkg;
  try {
    pkg = JSON.parse(content);
  } catch (err) {
    return {
      components: [],
      scripts: [],
      manifest: { type: 'package.json', ecosystem: 'npm', file: sourceFile, dir: getDirname(sourceFile), parseError: err.message, declaredDeps: [] },
      rootMeta: null,
    };
  }

  const dir = getDirname(sourceFile);
  const rootName = typeof pkg.name === 'string' ? pkg.name.trim() : '';
  const rootVersion = typeof pkg.version === 'string' ? pkg.version.trim() : '';
  const rootLicense = normalizeLicense(pkg.license);
  const rootSupplier = normalizeAuthor(pkg.author || pkg.publisher);

  const rootMeta = {
    ecosystem: 'npm',
    name: rootName,
    version: rootVersion,
    license: rootLicense,
    supplier: rootSupplier,
    sourceFile,
    sha256: fileHashes.sha256,
    sha512: fileHashes.sha512,
  };

  const components = [];
  const declaredDeps = [];
  const sections = [
    ['dependencies', 'runtime', true],
    ['devDependencies', 'dev', true],
    ['optionalDependencies', 'optional', true],
    ['peerDependencies', 'peer', true],
  ];

  for (const [section, scope, direct] of sections) {
    const deps = pkg[section];
    if (!deps || typeof deps !== 'object' || Array.isArray(deps)) continue;
    for (const [name, rawSpec] of Object.entries(deps)) {
      const spec = String(rawSpec ?? '').trim();
      const line = findLineForText(content, `"${name}"`);
      const isUrl = /^(?:https?:\/\/|git\+)/i.test(spec);
      const pinned = isPinnedNpmSpec(spec);
      const version = isUrl ? spec : spec.replace(/^[\^~>=<=\s]+/, '').trim();
      declaredDeps.push({ name, version: spec, scope });
      components.push({
        name,
        version: version || 'unknown',
        rawSpec: spec,
        ecosystem: 'npm',
        purl: buildPurl('npm', name, version && !isUrl ? version : ''),
        license: '',
        hashes: [],
        hashSource: '',
        pinned,
        sourceFile,
        sourceFileSha256: fileHashes.sha256,
        sourceFileSha512: fileHashes.sha512,
        line,
        sourceUrl: isUrl ? spec : '',
        scope,
        group: name.startsWith('@') ? name.split('/')[0] : '',
        supplier: '',
        direct,
        isLockfile: false,
      });
    }
  }

  const scripts = [];
  if (pkg.scripts && typeof pkg.scripts === 'object' && !Array.isArray(pkg.scripts)) {
    for (const hook of ['preinstall', 'install', 'postinstall', 'prepare']) {
      if (typeof pkg.scripts[hook] === 'string' && pkg.scripts[hook].trim()) {
        const command = pkg.scripts[hook].trim();
        scripts.push({
          hook,
          command,
          packageName: rootName || sourceFile,
          sourceFile,
          line: findLineForText(content, `"${hook}"`),
          fromLockfile: false,
        });
      }
    }
  }

  return {
    components,
    scripts,
    manifest: {
      type: 'package.json',
      ecosystem: 'npm',
      file: sourceFile,
      dir,
      declaredDeps,
      rootName,
      rootVersion,
      rootLicense,
      rootSupplier,
    },
    rootMeta,
  };
}

export function parsePackageLockJson(content, sourceFile, fileHashes) {
  let lock;
  try {
    lock = JSON.parse(content);
  } catch (err) {
    return {
      components: [],
      scripts: [],
      manifest: { type: 'package-lock.json', ecosystem: 'npm', file: sourceFile, dir: getDirname(sourceFile), parseError: err.message, resolvedDeps: [] },
      rootMeta: null,
    };
  }

  const dir = getDirname(sourceFile);
  const components = [];
  const scripts = [];
  const resolvedDeps = [];
  let rootMeta = null;

  if (lock.packages && typeof lock.packages === 'object') {
    const rootEntry = lock.packages[''] || {};
    const directSet = new Set([
      ...Object.keys(rootEntry.dependencies || {}),
      ...Object.keys(rootEntry.devDependencies || {}),
      ...Object.keys(rootEntry.optionalDependencies || {}),
      ...Object.keys(rootEntry.peerDependencies || {}),
    ]);

    rootMeta = {
      ecosystem: 'npm',
      name: typeof (rootEntry.name || lock.name) === 'string' ? String(rootEntry.name || lock.name).trim() : '',
      version: typeof (rootEntry.version || lock.version) === 'string' ? String(rootEntry.version || lock.version).trim() : '',
      license: normalizeLicense(rootEntry.license),
      supplier: normalizeAuthor(rootEntry.author),
      sourceFile,
      sha256: fileHashes.sha256,
      sha512: fileHashes.sha512,
    };

    for (const [pkgKey, entry] of Object.entries(lock.packages)) {
      if (pkgKey === '' || !entry || typeof entry !== 'object') continue;
      if (entry.link) continue;
      const name = (typeof entry.name === 'string' && entry.name.trim())
        ? entry.name.trim()
        : extractPackageNameFromLockKey(pkgKey);
      const version = typeof entry.version === 'string' ? entry.version.trim() : '';
      const resolved = typeof entry.resolved === 'string' ? entry.resolved.trim() : '';
      const license = normalizeLicense(entry.license);
      const hashObj = integrityToHashObject(entry.integrity);
      const hashes = hashObj ? [hashObj] : [];
      const line = findLineForText(content, `"${pkgKey}"`);

      let pinned = Boolean(version);
      if (resolved && /^(?:http:\/\/|git\+)/i.test(resolved)) {
        if (/^http:\/\//i.test(resolved) || /#(?:main|master|head)$/i.test(resolved)) {
          pinned = false;
        }
      }

      resolvedDeps.push({ name, version });
      components.push({
        name,
        version: version || 'unknown',
        rawSpec: resolved || version,
        ecosystem: 'npm',
        purl: buildPurl('npm', name, version),
        license,
        hashes,
        hashSource: hashObj ? 'lockfile-integrity' : '',
        pinned,
        sourceFile,
        sourceFileSha256: fileHashes.sha256,
        sourceFileSha512: fileHashes.sha512,
        line,
        sourceUrl: resolved,
        scope: entry.dev ? 'dev' : (entry.optional ? 'optional' : 'runtime'),
        group: name.startsWith('@') ? name.split('/')[0] : '',
        supplier: normalizeAuthor(entry.author),
        direct: directSet.has(name),
        isLockfile: true,
        hasInstallScript: Boolean(entry.hasInstallScript),
      });

      if (entry.scripts && typeof entry.scripts === 'object') {
        for (const hook of ['preinstall', 'install', 'postinstall']) {
          if (typeof entry.scripts[hook] === 'string' && entry.scripts[hook].trim()) {
            scripts.push({
              hook,
              command: entry.scripts[hook].trim(),
              packageName: name,
              sourceFile,
              line,
              fromLockfile: true,
            });
          }
        }
      }
    }
  } else if (lock.dependencies && typeof lock.dependencies === 'object') {
    const walkV1 = (depsMap, depth = 0) => {
      for (const [name, entry] of Object.entries(depsMap)) {
        if (!entry || typeof entry !== 'object') continue;
        const version = typeof entry.version === 'string' ? entry.version.trim() : '';
        const resolved = typeof entry.resolved === 'string' ? entry.resolved.trim() : '';
        const hashObj = integrityToHashObject(entry.integrity);
        const line = findLineForText(content, `"${name}"`);
        resolvedDeps.push({ name, version });
        components.push({
          name,
          version: version || 'unknown',
          rawSpec: resolved || version,
          ecosystem: 'npm',
          purl: buildPurl('npm', name, version),
          license: normalizeLicense(entry.license),
          hashes: hashObj ? [hashObj] : [],
          hashSource: hashObj ? 'lockfile-integrity' : '',
          pinned: Boolean(version) && !/^http:\/\//i.test(resolved),
          sourceFile,
          sourceFileSha256: fileHashes.sha256,
          sourceFileSha512: fileHashes.sha512,
          line,
          sourceUrl: resolved,
          scope: entry.dev ? 'dev' : 'runtime',
          group: name.startsWith('@') ? name.split('/')[0] : '',
          supplier: '',
          direct: depth === 0,
          isLockfile: true,
        });
        if (entry.dependencies && typeof entry.dependencies === 'object') {
          walkV1(entry.dependencies, depth + 1);
        }
      }
    };
    walkV1(lock.dependencies, 0);
  }

  return {
    components,
    scripts,
    manifest: {
      type: 'package-lock.json',
      ecosystem: 'npm',
      file: sourceFile,
      dir,
      resolvedDeps,
      lockfileVersion: lock.lockfileVersion ?? null,
    },
    rootMeta,
  };
}

export function parseRequirementsTxt(content, sourceFile, fileHashes) {
  const lines = content.split(/\r?\n/);
  const components = [];
  const declaredDeps = [];

  let i = 0;
  while (i < lines.length) {
    const startLine = i + 1;
    let combined = lines[i].trim();
    while (combined.endsWith('\\') && i + 1 < lines.length) {
      i += 1;
      combined = `${combined.slice(0, -1).trim()} ${lines[i].trim()}`;
    }
    i += 1;

    // Strip inline comments not inside URL fragments
    const commentIdx = combined.search(/\s+#|^#/);
    if (commentIdx !== -1) {
      combined = combined.slice(0, commentIdx).trim();
    }
    if (!combined) continue;
    if (/^(?:-r|--requirement|-c|--constraint|-i|--index-url|--extra-index-url|-f|--find-links|--trusted-host|-e|--editable)\b/.test(combined)) {
      continue;
    }

    const hashes = [];
    const hashMatches = combined.matchAll(/--hash=(sha256|sha384|sha512):([a-fA-F0-9]+)/g);
    for (const hm of hashMatches) {
      hashes.push({ alg: hm[1].toUpperCase().replace('SHA', 'SHA-'), content: hm[2].toLowerCase() });
    }
    const specWithoutFlags = combined.replace(/\s+--[a-zA-Z-]+=\S+/g, '').replace(/\s+--[a-zA-Z-]+/g, '').trim();
    const specNoMarker = specWithoutFlags.split(';')[0].trim();
    if (!specNoMarker) continue;

    // Direct URL or "pkg @ url"
    const atMatch = specNoMarker.match(/^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?\s*@\s*(\S+)$/);
    if (atMatch) {
      const [, name, url] = atMatch;
      const pinned = !/^http:\/\//i.test(url) && !/#(?:main|master|head)$/i.test(url) && /[@#][0-9a-f]{7,40}$/i.test(url);
      declaredDeps.push({ name, version: url });
      components.push({
        name,
        version: 'unknown',
        rawSpec: url,
        ecosystem: 'pypi',
        purl: buildPurl('pypi', name, ''),
        license: '',
        hashes,
        hashSource: hashes.length > 0 ? 'lockfile-integrity' : '',
        pinned,
        sourceFile,
        sourceFileSha256: fileHashes.sha256,
        sourceFileSha512: fileHashes.sha512,
        line: startLine,
        sourceUrl: url,
        scope: 'runtime',
        group: '',
        supplier: '',
        direct: true,
        isLockfile: hashes.length > 0,
      });
      continue;
    }

    if (/^(?:https?:\/\/|git\+)/i.test(specNoMarker)) {
      const url = specNoMarker;
      const nameGuess = url.split('/').pop()?.replace(/\.git.*$/, '')?.split('#')[0] || url;
      const pinned = !/^http:\/\//i.test(url) && !/#(?:main|master|head)$/i.test(url) && /#[0-9a-f]{7,40}$/i.test(url);
      declaredDeps.push({ name: nameGuess, version: url });
      components.push({
        name: nameGuess,
        version: 'unknown',
        rawSpec: url,
        ecosystem: 'pypi',
        purl: buildPurl('pypi', nameGuess, ''),
        license: '',
        hashes,
        hashSource: hashes.length > 0 ? 'lockfile-integrity' : '',
        pinned,
        sourceFile,
        sourceFileSha256: fileHashes.sha256,
        sourceFileSha512: fileHashes.sha512,
        line: startLine,
        sourceUrl: url,
        scope: 'runtime',
        group: '',
        supplier: '',
        direct: true,
        isLockfile: false,
      });
      continue;
    }

    const reqMatch = specNoMarker.match(/^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?\s*(===|==|~=|>=|<=|!=|>|<)?\s*([^\s,]+.*)?$/);
    if (!reqMatch) continue;
    const [, name, op = '', rest = ''] = reqMatch;
    const versionPart = rest.trim();
    const pinned = (op === '==' || op === '===') && Boolean(versionPart) && !versionPart.includes('*');
    const cleanVersion = pinned ? versionPart : (versionPart || 'unknown');
    declaredDeps.push({ name, version: `${op}${versionPart}` });
    components.push({
      name,
      version: cleanVersion,
      rawSpec: `${name}${op}${versionPart}`,
      ecosystem: 'pypi',
      purl: buildPurl('pypi', name, pinned ? cleanVersion : ''),
      license: '',
      hashes,
      hashSource: hashes.length > 0 ? 'lockfile-integrity' : '',
      pinned,
      sourceFile,
      sourceFileSha256: fileHashes.sha256,
      sourceFileSha512: fileHashes.sha512,
      line: startLine,
      sourceUrl: '',
      scope: 'runtime',
      group: '',
      supplier: '',
      direct: true,
      isLockfile: hashes.length > 0,
    });
  }

  return {
    components,
    scripts: [],
    manifest: {
      type: 'requirements.txt',
      ecosystem: 'pypi',
      file: sourceFile,
      dir: getDirname(sourceFile),
      declaredDeps,
    },
    rootMeta: null,
  };
}

function parseTomlQuotedString(value) {
  const v = String(value || '').trim();
  if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) {
    return v.slice(1, -1).trim();
  }
  return v;
}

export function parsePyprojectToml(content, sourceFile, fileHashes) {
  const lines = content.split(/\r?\n/);
  const components = [];
  const declaredDeps = [];
  let section = '';
  let inDepsArray = false;
  let rootName = '';
  let rootVersion = '';
  let rootLicense = '';
  let rootSupplier = '';

  const pushDepString = (rawDep, lineNo, scope = 'runtime') => {
    const dep = parseTomlQuotedString(rawDep.replace(/,$/, '').trim());
    if (!dep || dep.startsWith('#')) return;
    const noMarker = dep.split(';')[0].trim();
    const atMatch = noMarker.match(/^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?\s*@\s*(\S+)$/);
    if (atMatch) {
      const [, name, url] = atMatch;
      const pinned = !/^http:\/\//i.test(url) && !/#(?:main|master|head)$/i.test(url) && /#[0-9a-f]{7,40}$/i.test(url);
      declaredDeps.push({ name, version: url });
      components.push({
        name,
        version: 'unknown',
        rawSpec: url,
        ecosystem: 'pypi',
        purl: buildPurl('pypi', name, ''),
        license: '',
        hashes: [],
        hashSource: '',
        pinned,
        sourceFile,
        sourceFileSha256: fileHashes.sha256,
        sourceFileSha512: fileHashes.sha512,
        line: lineNo,
        sourceUrl: url,
        scope,
        group: '',
        supplier: '',
        direct: true,
        isLockfile: false,
      });
      return;
    }

    const m = noMarker.match(/^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?\s*(===|==|~=|>=|<=|!=|>|<)?\s*([^\s,]+.*)?$/);
    if (!m) return;
    const [, name, op = '', rest = ''] = m;
    const ver = rest.trim();
    const pinned = (op === '==' || op === '===') && Boolean(ver) && !ver.includes('*');
    declaredDeps.push({ name, version: `${op}${ver}` });
    components.push({
      name,
      version: ver || 'unknown',
      rawSpec: dep,
      ecosystem: 'pypi',
      purl: buildPurl('pypi', name, pinned ? ver : ''),
      license: '',
      hashes: [],
      hashSource: '',
      pinned,
      sourceFile,
      sourceFileSha256: fileHashes.sha256,
      sourceFileSha512: fileHashes.sha512,
      line: lineNo,
      sourceUrl: '',
      scope,
      group: '',
      supplier: '',
      direct: true,
      isLockfile: false,
    });
  };

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const raw = lines[i].trim();
    if (!raw || raw.startsWith('#')) continue;

    if (inDepsArray) {
      if (raw.includes(']')) {
        const beforeClose = raw.slice(0, raw.indexOf(']')).trim();
        if (beforeClose) {
          for (const item of beforeClose.split(',')) {
            if (item.trim()) pushDepString(item.trim(), lineNo);
          }
        }
        inDepsArray = false;
      } else {
        pushDepString(raw.replace(/#.*$/, '').trim(), lineNo);
      }
      continue;
    }

    const secMatch = raw.match(/^\[([^\]]+)\]$/);
    if (secMatch) {
      section = secMatch[1].trim();
      continue;
    }

    const kvMatch = raw.match(/^([A-Za-z0-9_.-]+)\s*=\s*(.+)$/);
    if (!kvMatch) continue;
    const [, key, rawVal] = kvMatch;
    const val = rawVal.replace(/\s+#.*$/, '').trim();

    if (section === 'project' || section === 'tool.poetry') {
      if (key === 'name' && !rootName) rootName = parseTomlQuotedString(val);
      if (key === 'version' && !rootVersion) rootVersion = parseTomlQuotedString(val);
      if (key === 'license' && !rootLicense) {
        const textMatch = val.match(/text\s*=\s*["']([^"']+)["']/);
        rootLicense = textMatch ? textMatch[1].trim() : parseTomlQuotedString(val);
      }
      if (key === 'authors' && !rootSupplier) {
        const nameMatch = val.match(/name\s*=\s*["']([^"']+)["']/);
        if (nameMatch) rootSupplier = nameMatch[1].trim();
        else {
          const strMatch = val.match(/["']([^"']+)["']/);
          if (strMatch) rootSupplier = strMatch[1].trim();
        }
      }
    }

    if (section === 'project' && key === 'dependencies') {
      if (val.startsWith('[')) {
        if (val.includes(']')) {
          const inner = val.slice(1, val.indexOf(']')).trim();
          if (inner) {
            for (const item of inner.split(',')) {
              if (item.trim()) pushDepString(item.trim(), lineNo);
            }
          }
        } else {
          inDepsArray = true;
          const afterOpen = val.slice(1).trim();
          if (afterOpen) pushDepString(afterOpen, lineNo);
        }
      }
    } else if (section === 'project.optional-dependencies' && val.startsWith('[') && val.includes(']')) {
      const inner = val.slice(1, val.indexOf(']')).trim();
      if (inner) {
        for (const item of inner.split(',')) {
          if (item.trim()) pushDepString(item.trim(), lineNo, 'optional');
        }
      }
    } else if (section === 'tool.poetry.dependencies' && key.toLowerCase() !== 'python') {
      const inlineVer = val.match(/version\s*=\s*["']([^"']+)["']/);
      const spec = inlineVer ? inlineVer[1] : parseTomlQuotedString(val);
      const pinned = Boolean(spec) && !/^[\^~><=*]/.test(spec) && !/^\s*$/.test(spec);
      const cleanVer = spec.replace(/^[\^~><=]+/, '').trim() || 'unknown';
      declaredDeps.push({ name: key, version: spec });
      components.push({
        name: key,
        version: cleanVer,
        rawSpec: `${key} = ${val}`,
        ecosystem: 'pypi',
        purl: buildPurl('pypi', key, pinned ? cleanVer : ''),
        license: '',
        hashes: [],
        hashSource: '',
        pinned,
        sourceFile,
        sourceFileSha256: fileHashes.sha256,
        sourceFileSha512: fileHashes.sha512,
        line: lineNo,
        sourceUrl: '',
        scope: 'runtime',
        group: '',
        supplier: '',
        direct: true,
        isLockfile: false,
      });
    }
  }

  return {
    components,
    scripts: [],
    manifest: {
      type: 'pyproject.toml',
      ecosystem: 'pypi',
      file: sourceFile,
      dir: getDirname(sourceFile),
      declaredDeps,
      rootName,
      rootVersion,
      rootLicense,
      rootSupplier,
    },
    rootMeta: rootName
      ? {
          ecosystem: 'pypi',
          name: rootName,
          version: rootVersion,
          license: rootLicense,
          supplier: rootSupplier,
          sourceFile,
          sha256: fileHashes.sha256,
          sha512: fileHashes.sha512,
        }
      : null,
  };
}

export function parseGoMod(content, sourceFile, fileHashes) {
  const lines = content.split(/\r?\n/);
  const components = [];
  const declaredDeps = [];
  let inRequire = false;
  let inReplace = false;
  let moduleName = '';
  let goVersion = '';

  const parseReqEntry = (line, lineNo) => {
    const indirect = /\/\/\s*indirect\b/i.test(line);
    const cleaned = line.replace(/\/\/.*$/, '').trim();
    const m = cleaned.match(/^(\S+)\s+(v?[0-9A-Za-z._+-]+)$/);
    if (!m) return;
    const [, name, version] = m;
    const pinned = /^v?\d+\.\d+\.\d+/.test(version) && !/^(?:latest|main|master)$/i.test(version);
    declaredDeps.push({ name, version });
    components.push({
      name,
      version,
      rawSpec: `${name} ${version}`,
      ecosystem: 'golang',
      purl: buildPurl('golang', name, version),
      license: '',
      hashes: [],
      hashSource: '',
      pinned,
      sourceFile,
      sourceFileSha256: fileHashes.sha256,
      sourceFileSha512: fileHashes.sha512,
      line: lineNo,
      sourceUrl: '',
      scope: indirect ? 'transitive' : 'runtime',
      group: '',
      supplier: '',
      direct: !indirect,
      isLockfile: false,
    });
  };

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const raw = lines[i].trim();
    if (!raw || raw.startsWith('//')) continue;

    if (inRequire) {
      if (raw === ')') {
        inRequire = false;
        continue;
      }
      parseReqEntry(raw, lineNo);
      continue;
    }

    if (inReplace) {
      if (raw === ')') {
        inReplace = false;
        continue;
      }
      const m = raw.replace(/\/\/.*$/, '').match(/^(\S+)(?:\s+\S+)?\s*=>\s*(\S+)(?:\s+(\S+))?/);
      if (m && /^https?:\/\//i.test(m[2])) {
        components.push({
          name: m[1],
          version: m[3] || 'unknown',
          rawSpec: raw,
          ecosystem: 'golang',
          purl: buildPurl('golang', m[1], m[3] || ''),
          license: '',
          hashes: [],
          hashSource: '',
          pinned: !/^http:\/\//i.test(m[2]),
          sourceFile,
          sourceFileSha256: fileHashes.sha256,
          sourceFileSha512: fileHashes.sha512,
          line: lineNo,
          sourceUrl: m[2],
          scope: 'runtime',
          group: '',
          supplier: '',
          direct: true,
          isLockfile: false,
        });
      }
      continue;
    }

    const modMatch = raw.match(/^module\s+(\S+)/);
    if (modMatch) {
      moduleName = modMatch[1];
      continue;
    }

    const goMatch = raw.match(/^go\s+(\S+)/);
    if (goMatch) {
      goVersion = goMatch[1];
      continue;
    }

    if (/^require\s*\($/.test(raw)) {
      inRequire = true;
      continue;
    }

    if (/^require\s+/.test(raw)) {
      parseReqEntry(raw.slice('require'.length).trim(), lineNo);
      continue;
    }

    if (/^replace\s*\($/.test(raw)) {
      inReplace = true;
      continue;
    }

    if (/^replace\s+/.test(raw)) {
      const m = raw.slice('replace'.length).trim().match(/^(\S+)(?:\s+\S+)?\s*=>\s*(\S+)(?:\s+(\S+))?/);
      if (m && /^https?:\/\//i.test(m[2])) {
        components.push({
          name: m[1],
          version: m[3] || 'unknown',
          rawSpec: raw,
          ecosystem: 'golang',
          purl: buildPurl('golang', m[1], m[3] || ''),
          license: '',
          hashes: [],
          hashSource: '',
          pinned: !/^http:\/\//i.test(m[2]),
          sourceFile,
          sourceFileSha256: fileHashes.sha256,
          sourceFileSha512: fileHashes.sha512,
          line: lineNo,
          sourceUrl: m[2],
          scope: 'runtime',
          group: '',
          supplier: '',
          direct: true,
          isLockfile: false,
        });
      }
    }
  }

  return {
    components,
    scripts: [],
    manifest: {
      type: 'go.mod',
      ecosystem: 'golang',
      file: sourceFile,
      dir: getDirname(sourceFile),
      declaredDeps,
      rootName: moduleName,
      goVersion,
    },
    rootMeta: moduleName
      ? {
          ecosystem: 'golang',
          name: moduleName,
          version: '',
          license: '',
          supplier: '',
          sourceFile,
          sha256: fileHashes.sha256,
          sha512: fileHashes.sha512,
        }
      : null,
  };
}

export function parseCargoLock(content, sourceFile, fileHashes) {
  const lines = content.split(/\r?\n/);
  const components = [];
  const resolvedDeps = [];
  let current = null;

  const flush = () => {
    if (!current || !current.name) return;
    const hashes = current.checksum
      ? [{ alg: 'SHA-256', content: current.checksum.toLowerCase() }]
      : [];
    const sourceUrl = current.source && /^(?:https?:\/\/|git\+)/i.test(current.source)
      ? current.source
      : (current.source?.startsWith('git+') ? current.source.slice(4) : '');
    const pinned = Boolean(current.version) && !/^http:\/\//i.test(sourceUrl);
    resolvedDeps.push({ name: current.name, version: current.version || '' });
    components.push({
      name: current.name,
      version: current.version || 'unknown',
      rawSpec: current.source || current.version || '',
      ecosystem: 'cargo',
      purl: buildPurl('cargo', current.name, current.version || ''),
      license: '',
      hashes,
      hashSource: hashes.length > 0 ? 'lockfile-integrity' : '',
      pinned,
      sourceFile,
      sourceFileSha256: fileHashes.sha256,
      sourceFileSha512: fileHashes.sha512,
      line: current.line,
      sourceUrl,
      scope: 'runtime',
      group: '',
      supplier: '',
      direct: true,
      isLockfile: true,
    });
    current = null;
  };

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const raw = lines[i].trim();
    if (!raw || raw.startsWith('#')) continue;
    if (raw === '[[package]]') {
      flush();
      current = { name: '', version: '', source: '', checksum: '', line: lineNo };
      continue;
    }
    if (!current) continue;
    const m = raw.match(/^([a-zA-Z0-9_-]+)\s*=\s*"([^"]*)"/);
    if (!m) continue;
    const [, key, val] = m;
    if (key === 'name') current.name = val;
    else if (key === 'version') current.version = val;
    else if (key === 'source') current.source = val;
    else if (key === 'checksum') current.checksum = val;
  }
  flush();

  return {
    components,
    scripts: [],
    manifest: {
      type: 'Cargo.lock',
      ecosystem: 'cargo',
      file: sourceFile,
      dir: getDirname(sourceFile),
      resolvedDeps,
    },
    rootMeta: null,
  };
}

export function parseCargoToml(content, sourceFile, fileHashes) {
  const lines = content.split(/\r?\n/);
  let section = '';
  let rootName = '';
  let rootVersion = '';
  let rootLicense = '';
  let rootSupplier = '';
  const declaredDeps = [];

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i].trim();
    if (!raw || raw.startsWith('#')) continue;
    const secMatch = raw.match(/^\[([^\]]+)\]$/);
    if (secMatch) {
      section = secMatch[1].trim();
      continue;
    }
    const kv = raw.match(/^([A-Za-z0-9_.-]+)\s*=\s*(.+)$/);
    if (!kv) continue;
    const [, key, val] = kv;
    if (section === 'package') {
      if (key === 'name') rootName = parseTomlQuotedString(val);
      if (key === 'version') rootVersion = parseTomlQuotedString(val);
      if (key === 'license') rootLicense = parseTomlQuotedString(val);
      if (key === 'authors') {
        const m = val.match(/["']([^"']+)["']/);
        if (m) rootSupplier = m[1];
      }
    } else if (section === 'dependencies' || section === 'dev-dependencies') {
      const inlineVer = val.match(/version\s*=\s*["']([^"']+)["']/);
      declaredDeps.push({ name: key, version: inlineVer ? inlineVer[1] : parseTomlQuotedString(val) });
    }
  }

  return {
    components: [],
    scripts: [],
    manifest: {
      type: 'Cargo.toml',
      ecosystem: 'cargo',
      file: sourceFile,
      dir: getDirname(sourceFile),
      declaredDeps,
      rootName,
      rootVersion,
      rootLicense,
      rootSupplier,
    },
    rootMeta: rootName
      ? {
          ecosystem: 'cargo',
          name: rootName,
          version: rootVersion,
          license: rootLicense,
          supplier: rootSupplier,
          sourceFile,
          sha256: fileHashes.sha256,
          sha512: fileHashes.sha512,
        }
      : null,
  };
}

function extractXmlTag(block, tagName) {
  const re = new RegExp(`<${tagName}>([\\s\\S]*?)<\\/${tagName}>`, 'i');
  const m = block.match(re);
  return m ? m[1].trim() : '';
}

export function parsePomXml(content, sourceFile, fileHashes) {
  const properties = {};
  const propsMatch = content.match(/<properties>([\s\S]*?)<\/properties>/i);
  if (propsMatch) {
    const tagRe = /<([A-Za-z0-9._-]+)>([^<]+)<\/\1>/g;
    let m;
    while ((m = tagRe.exec(propsMatch[1])) !== null) {
      properties[m[1]] = m[2].trim();
    }
  }

  const resolveProps = (value) =>
    String(value || '').replace(/\$\{([^}]+)\}/g, (_, key) => properties[key] || `\${${key}}`);

  // Strip dependencies block for top-level metadata extraction
  const stripped = content.replace(/<dependencies>[\s\S]*?<\/dependencies>/gi, '');
  const rootGroup = extractXmlTag(stripped, 'groupId');
  const rootArtifact = extractXmlTag(stripped, 'artifactId');
  const rootVersion = resolveProps(extractXmlTag(stripped, 'version'));
  const licensesBlock = stripped.match(/<licenses>([\s\S]*?)<\/licenses>/i)?.[1] || '';
  const rootLicense = extractXmlTag(licensesBlock, 'name');
  const orgBlock = stripped.match(/<organization>([\s\S]*?)<\/organization>/i)?.[1] || '';
  const rootSupplier = extractXmlTag(orgBlock, 'name');

  const components = [];
  const declaredDeps = [];
  const depRe = /<dependency>([\s\S]*?)<\/dependency>/gi;
  let dm;
  while ((dm = depRe.exec(content)) !== null) {
    const block = dm[1];
    const line = getLineNumber(content, dm.index);
    const groupId = resolveProps(extractXmlTag(block, 'groupId'));
    const artifactId = resolveProps(extractXmlTag(block, 'artifactId'));
    const rawVersion = resolveProps(extractXmlTag(block, 'version'));
    const scope = extractXmlTag(block, 'scope') || 'compile';
    if (!artifactId) continue;

    const pinned = Boolean(rawVersion) && !/[[\]()+,*]/.test(rawVersion) && !/LATEST|RELEASE|\$\{/i.test(rawVersion);
    const fullName = groupId ? `${groupId}:${artifactId}` : artifactId;
    declaredDeps.push({ name: fullName, version: rawVersion });
    components.push({
      name: artifactId,
      version: rawVersion || 'unknown',
      rawSpec: `${fullName}:${rawVersion || 'unspecified'}`,
      ecosystem: 'maven',
      purl: buildPurl('maven', artifactId, pinned ? rawVersion : '', groupId),
      license: '',
      hashes: [],
      hashSource: '',
      pinned,
      sourceFile,
      sourceFileSha256: fileHashes.sha256,
      sourceFileSha512: fileHashes.sha512,
      line,
      sourceUrl: '',
      scope,
      group: groupId,
      supplier: '',
      direct: true,
      isLockfile: false,
    });
  }

  return {
    components,
    scripts: [],
    manifest: {
      type: 'pom.xml',
      ecosystem: 'maven',
      file: sourceFile,
      dir: getDirname(sourceFile),
      declaredDeps,
      rootName: rootGroup && rootArtifact ? `${rootGroup}:${rootArtifact}` : rootArtifact,
      rootVersion,
      rootLicense,
      rootSupplier,
    },
    rootMeta: rootArtifact
      ? {
          ecosystem: 'maven',
          name: rootGroup && rootArtifact ? `${rootGroup}:${rootArtifact}` : rootArtifact,
          version: rootVersion,
          license: rootLicense,
          supplier: rootSupplier,
          sourceFile,
          sha256: fileHashes.sha256,
          sha512: fileHashes.sha512,
        }
      : null,
  };
}

export function parseBuildGradle(content, sourceFile, fileHashes) {
  const lines = content.split(/\r?\n/);
  const components = [];
  const declaredDeps = [];

  const strNotationRe = /\b(?:implementation|api|compileOnly|runtimeOnly|testImplementation|testRuntimeOnly|annotationProcessor|kapt|classpath)\s*(?:\(\s*|\s+)["']([^"':]+):([^"':]+)(?::([^"']+))?["']/;
  const mapNotationRe = /\b(?:implementation|api|compileOnly|runtimeOnly|testImplementation|classpath)\s*\(?\s*group\s*:\s*["']([^"']+)["']\s*,\s*name\s*:\s*["']([^"']+)["'](?:\s*,\s*version\s*:\s*["']([^"']+)["'])?/;

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const raw = lines[i].trim();
    if (!raw || raw.startsWith('//') || raw.startsWith('*')) continue;

    let m = raw.match(strNotationRe);
    if (!m) m = raw.match(mapNotationRe);
    if (!m) continue;

    const [, groupId, artifactId, version = ''] = m;
    const cleanVer = version.trim();
    const pinned = Boolean(cleanVer) && !/[+*[\]()]/.test(cleanVer) && !/latest\./i.test(cleanVer) && !cleanVer.includes('$');
    declaredDeps.push({ name: `${groupId}:${artifactId}`, version: cleanVer });
    components.push({
      name: artifactId,
      version: cleanVer || 'unknown',
      rawSpec: `${groupId}:${artifactId}:${cleanVer || 'unspecified'}`,
      ecosystem: 'maven',
      purl: buildPurl('maven', artifactId, pinned ? cleanVer : '', groupId),
      license: '',
      hashes: [],
      hashSource: '',
      pinned,
      sourceFile,
      sourceFileSha256: fileHashes.sha256,
      sourceFileSha512: fileHashes.sha512,
      line: lineNo,
      sourceUrl: '',
      scope: /test/i.test(raw) ? 'test' : 'runtime',
      group: groupId,
      supplier: '',
      direct: true,
      isLockfile: false,
    });
  }

  return {
    components,
    scripts: [],
    manifest: {
      type: getBasename(sourceFile),
      ecosystem: 'maven',
      file: sourceFile,
      dir: getDirname(sourceFile),
      declaredDeps,
    },
    rootMeta: null,
  };
}

export function parseGradleLockfile(content, sourceFile, fileHashes) {
  const lines = content.split(/\r?\n/);
  const components = [];
  const resolvedDeps = [];

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const raw = lines[i].trim();
    if (!raw || raw.startsWith('#') || raw.startsWith('empty=')) continue;
    const eqIdx = raw.indexOf('=');
    const coord = eqIdx === -1 ? raw : raw.slice(0, eqIdx).trim();
    const parts = coord.split(':');
    if (parts.length < 3) continue;
    const [groupId, artifactId, version] = parts;
    resolvedDeps.push({ name: `${groupId}:${artifactId}`, version });
    components.push({
      name: artifactId,
      version,
      rawSpec: coord,
      ecosystem: 'maven',
      purl: buildPurl('maven', artifactId, version, groupId),
      license: '',
      hashes: [],
      hashSource: '',
      pinned: Boolean(version) && !/[+*]/.test(version),
      sourceFile,
      sourceFileSha256: fileHashes.sha256,
      sourceFileSha512: fileHashes.sha512,
      line: lineNo,
      sourceUrl: '',
      scope: 'runtime',
      group: groupId,
      supplier: '',
      direct: true,
      isLockfile: true,
    });
  }

  return {
    components,
    scripts: [],
    manifest: {
      type: 'gradle.lockfile',
      ecosystem: 'maven',
      file: sourceFile,
      dir: getDirname(sourceFile),
      resolvedDeps,
    },
    rootMeta: null,
  };
}

export function parseManifestFile(relPath, content) {
  const posix = toPosixPath(relPath);
  const base = getBasename(posix).toLowerCase();
  const fileHashes = {
    sha256: sha256Hex(content),
    sha512: sha512Hex(content),
  };

  if (base === 'package-lock.json') return parsePackageLockJson(content, posix, fileHashes);
  if (base === 'package.json') return parsePackageJson(content, posix, fileHashes);
  if (isRequirementsFile(base)) return parseRequirementsTxt(content, posix, fileHashes);
  if (base === 'pyproject.toml') return parsePyprojectToml(content, posix, fileHashes);
  if (base === 'go.mod') return parseGoMod(content, posix, fileHashes);
  if (base === 'cargo.lock') return parseCargoLock(content, posix, fileHashes);
  if (base === 'cargo.toml') return parseCargoToml(content, posix, fileHashes);
  if (base === 'pom.xml') return parsePomXml(content, posix, fileHashes);
  if (base === 'build.gradle' || base === 'build.gradle.kts') return parseBuildGradle(content, posix, fileHashes);
  if (base === 'gradle.lockfile') return parseGradleLockfile(content, posix, fileHashes);
  return null;
}

function collectManifestPaths(rootDir, ignorePaths, currentDir = rootDir, out = []) {
  const entries = fs.readdirSync(currentDir, { withFileTypes: true })
    .sort((a, b) => a.name.localeCompare(b.name));

  for (const entry of entries) {
    const abs = path.join(currentDir, entry.name);
    const rel = toPosixPath(path.relative(rootDir, abs));
    if (isIgnoredPath(rel, ignorePaths)) continue;

    if (entry.isDirectory()) {
      collectManifestPaths(rootDir, ignorePaths, abs, out);
    } else if (entry.isFile()) {
      const lower = entry.name.toLowerCase();
      if (MANIFEST_BASENAMES.has(lower) || isRequirementsFile(lower)) {
        out.push({ abs, rel });
      }
    }
  }
  return out;
}

export function scanProject(rootDir, config = {}) {
  const resolvedRoot = path.resolve(rootDir);
  if (!fs.existsSync(resolvedRoot)) {
    throw new Error(`Target directory does not exist: '${resolvedRoot}'.`);
  }
  const ignorePaths = config.ignorePaths || [];
  const manifestPaths = collectManifestPaths(resolvedRoot, ignorePaths);

  const components = [];
  const scripts = [];
  const manifests = [];
  const rootMetaCandidates = [];
  const manifestHashes = {};

  for (const { abs, rel } of manifestPaths) {
    const content = fs.readFileSync(abs, 'utf8');
    const sha256 = sha256Hex(content);
    manifestHashes[rel] = sha256;
    const parsed = parseManifestFile(rel, content);
    if (!parsed) continue;
    components.push(...parsed.components);
    scripts.push(...parsed.scripts);
    manifests.push(parsed.manifest);
    if (parsed.rootMeta) rootMetaCandidates.push(parsed.rootMeta);
  }

  // Deduplicate package.json entries when a matching package-lock.json in the same
  // directory already provides the resolved version, SPDX license, and integrity hash.
  const lockedNpmByDirAndName = new Map();
  for (const comp of components) {
    if (comp.ecosystem === 'npm' && comp.isLockfile && comp.direct) {
      lockedNpmByDirAndName.set(`${getDirname(comp.sourceFile)}::${comp.name}`, comp);
    }
  }
  const dedupedComponents = components.filter((comp) => {
    if (comp.ecosystem !== 'npm' || comp.isLockfile) return true;
    const key = `${getDirname(comp.sourceFile)}::${comp.name}`;
    const locked = lockedNpmByDirAndName.get(key);
    if (!locked) return true;
    // Preserve explicit insecure URL or wildcard/latest risk from manifest if lockfile hid it
    if (comp.sourceUrl && !locked.sourceUrl) locked.sourceUrl = comp.sourceUrl;
    if (!comp.pinned && /^(?:latest|\*|next|canary)$/i.test(String(comp.rawSpec || '').trim())) {
      locked.pinned = false;
      locked.rawSpec = comp.rawSpec;
    }
    return false;
  });

  // Deterministic ordering
  dedupedComponents.sort((a, b) => (
    a.ecosystem.localeCompare(b.ecosystem)
    || a.name.localeCompare(b.name)
    || a.version.localeCompare(b.version)
    || a.sourceFile.localeCompare(b.sourceFile)
    || a.line - b.line
  ));

  const bundleLines = Object.keys(manifestHashes)
    .sort((a, b) => a.localeCompare(b))
    .map((k) => `${k}:${manifestHashes[k]}`);
  const bundleContent = `${bundleLines.join('\n')}\n`;
  const manifestSummarySha256 = sha256Hex(bundleContent);
  const manifestSummarySha512 = sha512Hex(bundleContent);

  const primaryRoot = rootMetaCandidates[0] || {};
  const project = {
    name: config.productName || primaryRoot.name || path.basename(resolvedRoot) || 'project',
    version: config.productVersion || primaryRoot.version || '',
    license: primaryRoot.license || '',
    supplier: config.supplier || primaryRoot.supplier || '',
    manifestSummarySha256,
    manifestSummarySha512,
  };

  return {
    rootDir: resolvedRoot,
    filesScanned: manifestPaths.length,
    manifestHashes,
    manifestSummarySha256,
    manifestSummarySha512,
    manifests,
    scripts,
    components: dedupedComponents,
    project,
  };
}
