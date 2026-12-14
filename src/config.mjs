import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';

export const defaults = {
  version: 1,
  mode: 'enforce',
  prompt: { secrets: 'block', pii: 'warn' },
  tools: { sensitivePaths: 'ask', denyCommands: ['env', 'printenv'], allowPaths: [] },
  output: { redact: true, fallback: 'warn' },
  proxy: {
    listen: '127.0.0.1:3426', upstream: 'http://127.0.0.1:3425',
    stripHeaders: ['x-anthropic-billing-header', 'x-claude-code-wiggly-dove'],
    stripMetadata: ['user_id'], maxBodyBytes: 32 * 1024 * 1024, failClosed: true, scanSecrets: true,
  },
  rules: { pii: false, extra: [] },
};

export const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
export const configPath = join(homedir(), '.claude-privacy', 'config.json');
export class ConfigError extends Error {}

function check(ok, message) {
  if (!ok) throw new ConfigError(message);
}

function merge(base, input, path = '') {
  check(isObject(input), `${path || 'config'} must be a JSON object`);
  check(Object.keys(input).every(key => Object.hasOwn(base, key)),
    `${path || 'config'} contains an unknown option; expected ${Object.keys(base).join(', ')}`);
  const result = structuredClone(base);
  for (const [key, value] of Object.entries(input)) {
    const name = path ? `${path}.${key}` : key;
    if (isObject(base[key])) result[key] = merge(base[key], value, name);
    else if (Array.isArray(base[key])) {
      check(Array.isArray(value) && value.every(item => typeof item === 'string' && item.trim()),
        `${name} must be an array of non-empty strings`);
      result[key] = [...value];
    } else {
      check(typeof value === typeof base[key], `${name} must be a ${typeof base[key]}`);
      result[key] = value;
    }
  }
  return result;
}

export function validateConfig(input) {
  const config = merge(defaults, input);
  const { version, mode, prompt, tools, output, proxy, rules } = config;
  check(version === 1, 'Only config version 1 is supported');
  check(['advise', 'enforce'].includes(mode), 'mode: use advise or enforce');
  for (const key of ['secrets', 'pii']) {
    check(['warn', 'block'].includes(prompt[key]), `prompt.${key}: use warn or block`);
  }
  check(['ask', 'deny'].includes(tools.sensitivePaths), 'tools.sensitivePaths: use ask or deny');
  check(tools.denyCommands.every(s => /^[\w.-]+$/.test(s)), 'tools.denyCommands: use executable names');
  check(tools.allowPaths.every(s => /^(?:~\/|\/|[A-Za-z]:[\\/])/.test(s)),
    'tools.allowPaths: use absolute paths or ~/ paths');
  check(output.fallback === 'warn', 'output.fallback must be warn');
  check(rules.extra.length === 0, 'rules.extra is reserved; leave it empty in v0.1');
  const listen = /^127\.0\.0\.1:([1-9]\d{0,4})$/.exec(proxy.listen);
  check(listen && Number(listen[1]) <= 65535, 'proxy.listen: use 127.0.0.1:port (1–65535)');
  const upstream = URL.canParse(proxy.upstream) && new URL(proxy.upstream);
  check(/^https?:\/\//i.test(proxy.upstream) && upstream && ['http:', 'https:'].includes(upstream.protocol) && !upstream.username &&
    !upstream.password && !/[?#\s\\]/.test(proxy.upstream) && upstream.port !== '0',
    'proxy.upstream: use an HTTP(S) base URL without credentials, query or fragment');
  check(!(['127.0.0.1', 'localhost'].includes(upstream.hostname) &&
    (upstream.port || (upstream.protocol === 'http:' ? '80' : '443')) === listen[1]),
    'proxy.upstream must not point to proxy.listen');
  check(Number.isSafeInteger(proxy.maxBodyBytes) && proxy.maxBodyBytes > 0 &&
    proxy.maxBodyBytes <= defaults.proxy.maxBodyBytes, 'proxy.maxBodyBytes: use 1–33554432');
  check(proxy.stripHeaders.every(name => /^[!#$%&'*+.^_`|~\w-]+$/.test(name) &&
    !/^(host|content-length|transfer-encoding|content-encoding)$/i.test(name)),
    'proxy.stripHeaders: use HTTP field names, not routing or framing fields');
  check(proxy.stripMetadata.includes('user_id') && proxy.stripMetadata.every(s => /^[\w.-]+$/.test(s)),
    'proxy.stripMetadata must include user_id; use simple field names');
  return config;
}

export function loadConfig() {
  try {
    const json = new TextDecoder('utf-8', { fatal: true }).decode(readFileSync(configPath));
    return validateConfig(JSON.parse(json));
  } catch (error) {
    if (error.code === 'ENOENT') return validateConfig({});
    if (error instanceof ConfigError) throw error;
    throw new ConfigError('Cannot read ~/.claude-privacy/config.json; check permissions and JSON syntax');
  }
}

export function initConfig() {
  mkdirSync(dirname(configPath), { recursive: true, mode: 0o700 });
  writeFileSync(configPath, JSON.stringify(defaults, null, 2) + '\n', { flag: 'wx', mode: 0o600 });
}
