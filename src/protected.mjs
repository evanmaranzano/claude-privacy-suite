import { lstatSync, opendirSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, join } from 'node:path';

const roots = ['.ssh', '.aws', '.gnupg', '.kube', '.docker', '.azure'];
export const protectedNames = [
  ...roots, '.env', '.env.local', '.env.production', '.npmrc', '.pypirc', '.netrc', '.git-credentials',
  '.credentials.json', 'id_rsa', 'id_dsa', 'id_ecdsa', 'id_ed25519', 'credentials', 'credentials.json',
  ...['secret', 'secrets'].flatMap(name => ['', '.json', '.toml', '.yml', '.yaml'].map(ext => name + ext)),
];

const names = new Set(protectedNames);
export function protectedName(segment) {
  const name = segment.split(':')[0].replace(/[ .]+$/, '').toLowerCase();
  return names.has(name) || name.startsWith('.env.') || /\.(?:pem|key|p12|pfx)$/.test(name);
}

const stat = file => statSync(file, { bigint: true, throwIfNoEntry: false });
const id = info => `${info.dev}:${info.ino}`;
const stamp = info => info && `${id(info)}:${info.mtimeNs}`;
let cache;

function collect(bases) {
  const watched = new Map();
  const ids = new Set();
  let remaining = 2000;
  let degraded = false;

  function visit(file, depth) {
    try {
      const info = stat(file);
      // Re-check known names (including absent ones) and each directory we
      // actually walked. Changes deep in a tree need not touch its root mtime.
      if (!depth || info?.isDirectory()) watched.set(file, stamp(info));
      if (!info) return;
      ids.add(id(info));
      if (!info.isDirectory()) return;
      if (!depth && !roots.includes(basename(file))) return;
      if (!depth && lstatSync(file).isSymbolicLink()) { degraded = true; return; }
      if (depth >= 4 || remaining === 0) { degraded = true; return; }
      const dir = opendirSync(file);
      try {
        while (remaining > 0) {
          const child = dir.readSync();
          if (!child) return;
          remaining--;
          if (!child.isSymbolicLink()) visit(join(file, child.name), depth + 1);
        }
        degraded = true;
      } finally { dir.closeSync(); }
    } catch { degraded = true; }
  }

  for (const base of bases) {
    for (const name of protectedNames) visit(join(base, name), 0);
  }
  if (degraded) console.error('Privacy: limited hard-link coverage (index incomplete or traversal budget reached)');
  return { bases, watched, ids, degraded };
}

export function protectedIdentity(file, cwd) {
  let target;
  try { target = stat(file); }
  catch { return 'unknown'; } // The caller still checks lexical and canonical paths.
  if (!target?.isFile() || target.nlink < 2n) return 'not-sensitive';
  const bases = [...new Set([cwd, dirname(file), homedir()])];
  if (cache && !cache.degraded && cache.bases.length === bases.length && bases.every((b, i) => b === cache.bases[i])) {
    try {
      let valid = true;
      for (const [name, saved] of cache.watched) {
        if (stamp(stat(name)) !== saved) { valid = false; break; }
      }
      if (valid) return cache.ids.has(id(target)) ? 'sensitive' : 'not-sensitive';
    } catch { /* rebuild and report any incomplete coverage */ }
  }
  const current = collect(bases);
  // An incomplete identity set cannot certify a miss or seed a later cache hit.
  cache = current.degraded ? undefined : current;
  if (current.ids.has(id(target))) return 'sensitive';
  return current.degraded ? 'unknown' : 'not-sensitive';
}
