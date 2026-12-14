import { homedir } from 'node:os';
import { posix } from 'node:path';
import { isObject } from '../config.mjs';
import { scan } from '../scan.mjs';

function normalize(path) {
  const value = path.replaceAll('\\', '/').replace(/^~(?=\/)/, () => homedir().replaceAll('\\', '/'));
  return posix.normalize(value).replace(/\/$/, '');
}

export function sensitivePath(path, allowPaths = [], cwd = process.cwd()) {
  const raw = normalize(path);
  const full = /^(?:\/|[A-Za-z]:\/)/.test(raw) ? raw : normalize(`${cwd}/${raw}`);
  if (allowPaths.some(item => normalize(item) === full)) return false;
  return full.split('/').some(segment => {
    const name = segment.split(':')[0].replace(/[ .]+$/, '');
    return /^(?:\.env(?:\..*)?|\.ssh|\.aws|\.gnupg|\.kube|\.docker|\.azure|\.npmrc|\.pypirc|\.netrc|\.git-credentials|\.credentials\.json|id_(?:rsa|dsa|ecdsa|ed25519)|credentials(?:\.json)?|secrets?(?:\.(?:json|toml|ya?ml))?|.*\.(?:pem|key|p12|pfx))$/i.test(name);
  });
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
    flagged = sensitive(path) || (name === 'Grep' && data.glob &&
      (sensitive(data.glob) || sensitive(data.glob.replace(/[*?]/g, ''))));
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
