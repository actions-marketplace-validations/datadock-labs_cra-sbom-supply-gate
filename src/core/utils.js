import crypto from 'node:crypto';
import path from 'node:path';

export function toPosixPath(filePath) {
  return String(filePath || '')
    .replace(/\\/g, '/')
    .replace(/^\.\//, '')
    .replace(/\/+/g, '/');
}

export function getBasename(filePath) {
  return path.posix.basename(toPosixPath(filePath));
}

export function getDirname(filePath) {
  const dir = path.posix.dirname(toPosixPath(filePath));
  return dir === '.' ? '' : dir;
}

export function getLineNumber(text, index) {
  if (!text || index <= 0) return 1;
  let line = 1;
  const end = Math.min(index, text.length);
  for (let i = 0; i < end; i += 1) {
    if (text.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

export function sha256Hex(input) {
  return crypto.createHash('sha256').update(input).digest('hex');
}

export function sha512Hex(input) {
  return crypto.createHash('sha512').update(input).digest('hex');
}

export function deterministicUuidFromHex(hexDigest) {
  const hex = String(hexDigest || '').padEnd(32, '0').slice(0, 32).toLowerCase();
  const timeLow = hex.slice(0, 8);
  const timeMid = hex.slice(8, 12);
  const timeHi = `5${hex.slice(13, 16)}`;
  const clockHiNum = (parseInt(hex.slice(16, 18), 16) & 0x3f) | 0x80;
  const clockSeq = `${clockHiNum.toString(16).padStart(2, '0')}${hex.slice(18, 20)}`;
  const node = hex.slice(20, 32);
  return `${timeLow}-${timeMid}-${timeHi}-${clockSeq}-${node}`;
}

export function integrityToHashObject(integrity) {
  const raw = String(integrity || '').trim();
  if (!raw) return null;
  const parts = raw.split(/\s+/);
  for (const preferred of ['sha512', 'sha384', 'sha256', 'sha1']) {
    for (const part of parts) {
      const idx = part.indexOf('-');
      if (idx === -1) continue;
      const algo = part.slice(0, idx).toLowerCase();
      const b64 = part.slice(idx + 1);
      if (algo === preferred && b64) {
        try {
          const hex = Buffer.from(b64, 'base64').toString('hex');
          if (hex.length > 0) {
            const algMap = {
              sha512: 'SHA-512',
              sha384: 'SHA-384',
              sha256: 'SHA-256',
              sha1: 'SHA-1',
            };
            return { alg: algMap[preferred], content: hex };
          }
        } catch {
          return null;
        }
      }
    }
  }
  return null;
}

export function buildPurl(ecosystem, name, version = '', group = '') {
  const eco = String(ecosystem || '').toLowerCase();
  const cleanName = String(name || '').trim();
  if (!eco || !cleanName) return '';
  const enc = (s) => encodeURIComponent(s).replace(/%40/g, '%40');
  const verPart = version && version !== 'unknown' && version !== 'UNKNOWN'
    ? `@${encodeURIComponent(String(version).trim())}`
    : '';

  if (eco === 'npm') {
    if (cleanName.startsWith('@') && cleanName.includes('/')) {
      const [scope, pkg] = cleanName.split('/', 2);
      return `pkg:npm/${encodeURIComponent(scope)}/${enc(pkg)}${verPart}`;
    }
    return `pkg:npm/${enc(cleanName)}${verPart}`;
  }

  if (eco === 'pypi') {
    const normalized = cleanName.toLowerCase().replace(/[-_.]+/g, '-');
    return `pkg:pypi/${enc(normalized)}${verPart}`;
  }

  if (eco === 'golang') {
    const cleaned = cleanName.replace(/^\/+/, '');
    const parts = cleaned.split('/').map((seg) => encodeURIComponent(seg));
    return `pkg:golang/${parts.join('/')}${verPart}`;
  }

  if (eco === 'cargo') {
    return `pkg:cargo/${enc(cleanName)}${verPart}`;
  }

  if (eco === 'maven') {
    let grp = group;
    let art = cleanName;
    if (!grp && cleanName.includes(':')) {
      const idx = cleanName.indexOf(':');
      grp = cleanName.slice(0, idx);
      art = cleanName.slice(idx + 1);
    }
    if (grp) {
      return `pkg:maven/${encodeURIComponent(grp)}/${encodeURIComponent(art)}${verPart}`;
    }
    return `pkg:maven/${encodeURIComponent(art)}${verPart}`;
  }

  return `pkg:${eco}/${enc(cleanName)}${verPart}`;
}

export function levenshtein(a, b) {
  const s = String(a || '');
  const t = String(b || '');
  if (s === t) return 0;
  if (s.length === 0) return t.length;
  if (t.length === 0) return s.length;

  let prev = new Array(t.length + 1);
  let curr = new Array(t.length + 1);
  for (let j = 0; j <= t.length; j += 1) prev[j] = j;

  for (let i = 1; i <= s.length; i += 1) {
    curr[0] = i;
    const sc = s.charCodeAt(i - 1);
    for (let j = 1; j <= t.length; j += 1) {
      const cost = sc === t.charCodeAt(j - 1) ? 0 : 1;
      curr[j] = Math.min(
        prev[j] + 1,
        curr[j - 1] + 1,
        prev[j - 1] + cost,
      );
    }
    const tmp = prev;
    prev = curr;
    curr = tmp;
  }

  return prev[t.length];
}

export function isDamerauTransposition(a, b) {
  const s = String(a || '');
  const t = String(b || '');
  if (s.length !== t.length || s === t) return false;
  const diffs = [];
  for (let i = 0; i < s.length; i += 1) {
    if (s[i] !== t[i]) diffs.push(i);
    if (diffs.length > 2) return false;
  }
  if (diffs.length !== 2) return false;
  const [i, j] = diffs;
  return j === i + 1 && s[i] === t[j] && s[j] === t[i];
}

export function extractLicenseIds(licenseExpr) {
  const raw = String(licenseExpr || '').trim();
  if (!raw || /^(none|noassertion|unknown|unlicensed)$/i.test(raw)) return [];
  const cleaned = raw.replace(/[()]/g, ' ');
  return cleaned
    .split(/\s+(?:AND|OR|WITH|\/)\s+|\s*[,;]\s*/i)
    .map((tok) => tok.trim().replace(/\+$/, '-or-later'))
    .filter(Boolean);
}

export function licenseMatchesPattern(licenseId, pattern) {
  const lic = String(licenseId || '').trim().toUpperCase();
  const pat = String(pattern || '').trim().toUpperCase();
  if (!lic || !pat) return false;
  if (pat === lic) return true;
  if (pat.endsWith('*')) {
    const prefix = pat.slice(0, -1);
    return lic.startsWith(prefix);
  }
  if (pat.endsWith('-')) {
    return lic.startsWith(pat);
  }
  // Exact match or base family match when pattern has no version (e.g. "GPL" matches "GPL-3.0-only")
  if (!pat.includes('-') && lic.startsWith(`${pat}-`)) {
    return true;
  }
  return false;
}

export function sanitizeSpdxId(raw) {
  const cleaned = String(raw || 'pkg')
    .replace(/[^a-zA-Z0-9.-]/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '');
  return cleaned || 'pkg';
}

function globToRegExp(glob) {
  let out = '^';
  const normalized = toPosixPath(glob);
  for (let i = 0; i < normalized.length; i += 1) {
    const ch = normalized[i];
    if (ch === '*') {
      if (normalized[i + 1] === '*') {
        if (normalized[i + 2] === '/') {
          out += '(?:.*/)?';
          i += 2;
        } else {
          out += '.*';
          i += 1;
        }
      } else {
        out += '[^/]*';
      }
    } else if (ch === '?') {
      out += '[^/]';
    } else if (/[.+^${}()|[\]\\]/.test(ch)) {
      out += `\\${ch}`;
    } else {
      out += ch;
    }
  }
  out += '$';
  return new RegExp(out);
}

export function matchesIgnorePattern(relPath, pattern) {
  const normalizedPath = toPosixPath(relPath).replace(/\/+$/, '');
  const normalizedPattern = toPosixPath(pattern).replace(/\/+$/, '');
  if (!normalizedPattern) return false;
  if (/[*?]/.test(normalizedPattern)) {
    return globToRegExp(normalizedPattern).test(normalizedPath);
  }
  if (!normalizedPattern.includes('/')) {
    return normalizedPath.split('/').includes(normalizedPattern);
  }
  return (
    normalizedPath === normalizedPattern ||
    normalizedPath.startsWith(`${normalizedPattern}/`)
  );
}

export function isIgnoredPath(relPath, ignorePaths = []) {
  const normalized = toPosixPath(relPath);
  return ignorePaths.some((pattern) => matchesIgnorePattern(normalized, pattern));
}

export function escapeCsvCell(value) {
  let str = String(value ?? '');
  // Formula injection neutralization (CWE-1236)
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function escapeGitHubAnnotationValue(value) {
  return String(value || '')
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A');
}

export function escapeGitHubAnnotationProperty(value) {
  return escapeGitHubAnnotationValue(value)
    .replace(/:/g, '%3A')
    .replace(/,/g, '%2C');
}

export function escapeMarkdownCell(value) {
  return String(value ?? '')
    .replace(/\\/g, '\\\\')
    .replace(/\|/g, '\\|')
    .replace(/\r?\n/g, ' ')
    .trim();
}
