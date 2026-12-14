import { realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, isAbsolute, join, normalize, sep } from 'node:path';

function expand(path) {
  return path.replaceAll('\\', '/')
    .replace(/^~(?=\/|$)/, () => homedir())
    .replace(/%([\w]+)%|\$\{(\w+)\}|\$(?:env:)?([a-z_][\w]*)/gi, (token, win, braced, bare) =>
      process.env[win ?? braced ?? bare] ?? token);
}

function hasSensitiveSegment(path) {
  return path.split(/[\\/]/).some(segment => {
    const name = segment.split(':')[0].replace(/[ .]+$/, '');
    return /^(?:\.env(?:\..*)?|\.ssh|\.aws|\.gnupg|\.kube|\.docker|\.azure|\.npmrc|\.pypirc|\.netrc|\.git-credentials|\.credentials\.json|id_(?:rsa|dsa|ecdsa|ed25519)|credentials(?:\.json)?|secrets?(?:\.(?:json|toml|ya?ml))?|.*\.(?:pem|key|p12|pfx))$/i.test(name);
  });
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
  const expanded = expand(path);
  // Drive-relative and network/device names are ambiguous or can trigger I/O
  // outside the local filesystem. Never probe them just to decide policy.
  if (/^[a-z]:(?![\\/])/i.test(expanded)) return;
  // A shell glob token does not become a filesystem wildcard here. Return a
  // literal candidate if its existing parent can be canonically checked;
  // otherwise preserve lexical matching without probing a constructed path.
  if (/[*?[]/.test(path)) {
    const parent = localPath(dirname(expanded), cwd);
    return parent ? join(canonical(parent), basename(expanded)) : hasSensitiveSegment(expanded) ? expanded : undefined;  }
  const full = isAbsolute(expanded) ? expanded : `${cwd.replace(/[\\/]+$/, '')}${sep}${expanded}`;
  if (/^[\\/]{2}/.test(full) || /[\0]/.test(full)) return;
  if (process.platform === 'win32' && (/^[\\/]dev[\\/]/i.test(full) ||
      /(?:^|[\\/])(?:con|prn|aux|nul|com\d|lpt\d)(?:\.|$)/i.test(full))) return;
  return full;
}

export function inspectPath(path, allowPaths = [], cwd = process.cwd()) {
  const full = localPath(path, cwd);
  if (!full) return { sensitive: true };
  try {
    const file = canonical(full);
    const flagged = hasSensitiveSegment(normalize(full)) || hasSensitiveSegment(file);
    const allowed = flagged && allowPaths.some(item => {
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

export function sensitivePath(path, allowPaths, cwd) {
  return inspectPath(path, allowPaths, cwd).sensitive;
}
