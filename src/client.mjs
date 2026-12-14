import { accessSync, constants } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { delimiter, isAbsolute, join, relative } from 'node:path';
import { homedir } from 'node:os';

// Do not let Windows resolve a bare executable name against an untrusted cwd.
export function clientExecutable() {
  for (const dir of (process.env.PATH ?? '').split(delimiter)) {
    if (!isAbsolute(dir) || !relative(process.cwd(), dir)) continue;
    const file = join(dir, process.platform === 'win32' ? 'claude.exe' : 'claude');
    try {
      accessSync(file, constants.X_OK);
      return file;
    } catch { /* try the next PATH directory */ }
  }
}

export function clientVersion() {
  const file = clientExecutable();
  if (!file) return;
  try {
    const text = execFileSync(file, ['--version'], {
      cwd: homedir(), encoding: 'utf8', timeout: 4000, windowsHide: true, stdio: ['ignore', 'pipe', 'ignore'],
    });
    return /^(\d+\.\d+\.\d+) \(Claude Code\)$/.exec(text.trim())?.[1];
  } catch { return undefined; }
}

export function atLeast(version, minimumPatch) {
  const [major, minor, patch] = (version || '').split('.').map(Number);
  return major > 2 || (major === 2 && (minor > 1 || (minor === 1 && patch >= minimumPatch)));
}

export function supportsReplacement(version = clientVersion()) {
  return atLeast(version, 121);
}
