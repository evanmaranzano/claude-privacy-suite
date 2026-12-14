import { closeSync, constants, fstatSync, openSync, readSync, statSync } from 'node:fs';
import { posix } from 'node:path';
import { isObject } from '../config.mjs';
import { hasSecret, isSecretField, scan } from '../scan.mjs';
import { inspectPath, sensitivePath } from '../paths.mjs';

export { sensitivePath };
export const preScanLimit = 256 * 1024;

function matches(text) {
  if (!text || (!/[0-9A-Z"]/.test(text) && !/key/i.test(text))) return false;
  if (hasSecret(text)) return true;
  try {
    const value = JSON.parse(text);
    if (typeof value === 'string' || Array.isArray(value)) {
      const text = JSON.stringify(value);
      return hasSecret(text) || /(?:key|assign)[^\n]{0,30}/i.test(text) && hasSecret(value.toString());
    }
    if (isObject(value)) return Object.entries(value).some(([key, child]) =>
      isSecretField(key, child) || typeof child === 'string' && hasSecret(child));
  } catch {
    // The text is not a literal string wrapper; keep the raw scan result.
  }
  return false;
}

function readContainsSecret(file) {
  const stat = statSync(file, { throwIfNoEntry: false });
  if (!stat) return false;
  if (!stat.isFile()) throw new Error();
  const fd = openSync(file, constants.O_RDONLY | constants.O_NONBLOCK);
  try {
    if (!fstatSync(fd).isFile()) throw new Error();
    const buffer = Buffer.alloc(preScanLimit);
    let length = 0;
    while (length < buffer.length) {
      const count = readSync(fd, buffer, length, buffer.length - length, null);
      if (!count) break;
      length += count;
    }
    const text = buffer.toString('utf8', 0, length);
    return matches(text) || (text.includes('\0') && matches(buffer.toString('utf16le', 0, length)));
  } finally {
    closeSync(fd);
  }
}

export function decision(permissionDecision, permissionDecisionReason) {
  return { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision, permissionDecisionReason } };
}

export function interactive(input, env = process.env) {
  if (['dontAsk', 'bypassPermissions'].includes(input.permission_mode) || env.CI ||
      env.CLAUDE_CODE_IS_NONINTERACTIVE === '1' || input.is_interactive === false) return false;
  return env.CLAUDE_CODE_ENTRYPOINT === 'cli';
}

export function preToolGuard(input, config, canAsk = interactive(input)) {
  const { tool_name: name, tool_input: data, cwd } = input;
  if (typeof name !== 'string' || !name || !isObject(data)) throw new Error();
  const policy = config.tools;
  const respond = (action, reason) => config.mode === 'advise' ? { systemMessage: reason } : decision(action, reason);
  const sensitive = path => sensitivePath(path, policy.allowPaths, cwd);
  let flagged;
  if (name === 'Read' || name === 'Grep') {
    const path = name === 'Read' ? data.file_path : data.path ?? '.';
    if (typeof path !== 'string' || !path || (name === 'Grep' && data.glob != null && typeof data.glob !== 'string')) {
      throw new Error();
    }
    const target = inspectPath(path, policy.allowPaths, cwd);
    flagged = target.sensitive || (name === 'Grep' && data.glob &&
      (sensitive(data.glob) || sensitive(data.glob.replace(/[*?]/g, ''))));
    if (name === 'Read' && !flagged && readContainsSecret(target.file)) {
      return respond('deny', 'Privacy: secret found in Read prefix');
    }
  } else if (name === 'Bash') {
    if (typeof data.command !== 'string' || !data.command.trim()) throw new Error();
    const tokens = data.command.match(/(?:[^\s'";|&()<>]+|"[^"]*"|'[^']*')+/g) ?? [];
    const words = tokens.map(token => token.replace(/["']/g, '').replaceAll('\\', '/'));
    const blocked = policy.denyCommands.map(cmd => cmd.toLowerCase());
    if (words.some(word => blocked.includes(posix.basename(word).toLowerCase().replace(/\.exe$/, '')))
        || scan(data.command).matches.length) return respond('deny', 'Privacy: restricted command or secret');
    flagged = words.some(word => sensitive(word.slice(word.indexOf('=') + 1)));
  } else return {};
  if (!flagged) return {};
  return respond(canAsk ? policy.sensitivePaths : 'deny', 'Privacy: sensitive path');
}
