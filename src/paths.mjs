import { realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, isAbsolute, join, normalize, sep } from 'node:path';
import { globSensitive } from './glob.mjs';
import { protectedIdentity, protectedName } from './protected.mjs';

function expand(path) {
  return path.replace(/^~(?=[\\/]|$)/, () => homedir())
    .replace(/%([\w]+)%|\$\{(\w+)\}|\$(?:env:)?([a-z_][\w]*)/gi, (token, win, braced, bare) =>
      process.env[win ?? braced ?? bare] ?? token);
}

function hasSensitiveSegment(path) {
  return path.split(/[\\/]/).some(protectedName);
}

function canonical(path) {
  const tail = [];
  for (;;) {
    try {
      return join(realpathSync.native(path), ...tail.reverse());
    } catch (error) {
      const parent = dirname(path);
      if (error.code !== 'ENOENT' || parent === path) throw error;
      tail.push(basename(path));
      path = parent;
    }
  }
}

function localPath(path, cwd) {
  const expanded = expand(path).replaceAll('\\', '/');
  // Drive-relative and network/device names are ambiguous or can trigger I/O
  // outside the local filesystem. Never probe them just to decide policy.
  if (/^[a-z]:(?![\\/])/i.test(expanded)) return;
  const full = isAbsolute(expanded) ? expanded : `${cwd.replace(/[\\/]+$/, '')}${sep}${expanded}`;
  if (/^[\\/]{2}/.test(full) || /[\0]/.test(full)) return;
  if (process.platform === 'win32' && (/^[\\/]dev[\\/]/i.test(full) ||
      /(?:^|[\\/])(?:con|prn|aux|nul|com\d|lpt\d)(?:\.|$)/i.test(full))) return;
  return full;
}

function inspectLiteral(full, allowPaths, cwd) {
  try {
    const file = canonical(full);
    const named = hasSensitiveSegment(normalize(full)) || hasSensitiveSegment(file);
    const identity = named ? 'sensitive' : protectedIdentity(file, cwd);
    const flagged = named || identity === 'sensitive' || identity === 'unknown';
    const allowed = identity !== 'unknown' && flagged && allowPaths.some(item => {
      const candidate = localPath(item, cwd);
      if (!candidate) return false;
      try { return canonical(candidate) === file; }
      catch { return false; }
    });
    return { file, sensitive: flagged && !allowed };
  } catch {
    return { sensitive: true };
  }
}

export function inspectPath(path, allowPaths = [], cwd = process.cwd()) {
  const full = localPath(path, cwd);
  if (!full) return { sensitive: true };
  if (globSensitive(expand(path), cwd, candidate => inspectLiteral(candidate, allowPaths, cwd).sensitive)) {
    return { sensitive: true };
  }
  return inspectLiteral(full, allowPaths, cwd);
}

export function sensitivePath(path, allowPaths, cwd) {
  return inspectPath(path, allowPaths, cwd).sensitive;
}
