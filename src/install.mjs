import { readFileSync, writeFileSync, mkdirSync, renameSync, lstatSync, unlinkSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isDeepStrictEqual } from 'node:util';
import { ConfigError, isObject } from './config.mjs';

function snippet(name) {
  return JSON.parse(readFileSync(new URL(`../templates/${name}.snippet.json`, import.meta.url), 'utf8'));
}

export function mergeSettings(settings, listen) {
  if (!isObject(settings) || ('env' in settings && !isObject(settings.env)) ||
      ('hooks' in settings && !isObject(settings.hooks))) {
    throw new ConfigError('Settings, env and hooks must be JSON objects');
  }
  const result = structuredClone(settings);
  result.env = { ...settings.env, ...snippet('settings').env, ANTHROPIC_BASE_URL: `http://${listen}` };
  result.hooks ??= {};
  const cli = fileURLToPath(new URL('../bin/claude-privacy.mjs', import.meta.url));
  for (const [event, [group]] of Object.entries(snippet('hooks').hooks)) {
    if (!(event in result.hooks)) result.hooks[event] = [];
    const entries = result.hooks[event];
    if (!Array.isArray(entries) || entries.some(entry => !Array.isArray(entry?.hooks))) {
      throw new ConfigError(`Settings hooks.${event} must contain hook groups`);
    }
    group.hooks[0].command = process.execPath;
    group.hooks[0].args[0] = cli;
    if (!entries.some(item => isDeepStrictEqual(item, group))) entries.push(group);
  }
  return result;
}

export function install(file, listen, write) {
  let original;
  if (file) {
    const info = lstatSync(file, { throwIfNoEntry: false });
    if (info && !info.isFile()) throw new ConfigError('Expected a regular settings file, not a link or directory');
    if (info) original = readFileSync(file);
  }
  let current = {};
  if (original) {
    try { current = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(original)); }
    catch { throw new ConfigError('Invalid settings JSON; fix syntax before installing'); }
  }
  const result = mergeSettings(current, listen);
  const text = JSON.stringify(result, null, 2) + '\n';
  if (!isDeepStrictEqual(JSON.parse(text), result)) throw new ConfigError('Settings failed JSON validation');
  if (isDeepStrictEqual(current, result)) return 'Already installed; unchanged';
  if (!write) return `Dry run: merge ${Object.keys(snippet('settings').env).join(', ')} and three hooks; no files written`;
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
  const id = randomUUID();
  const backup = `${file}.${id}.bak`;
  const temp = `${file}.${id}.tmp`;
  const exclusive = { flag: 'wx', mode: 0o600 };
  if (original) writeFileSync(backup, original, exclusive);
  writeFileSync(temp, text, exclusive);
  try {
    if (!isDeepStrictEqual(JSON.parse(readFileSync(temp, 'utf8')), result)) throw new ConfigError('Staged JSON mismatch');
    if (original ? !original.equals(readFileSync(file)) : lstatSync(file, { throwIfNoEntry: false })) {
      throw new ConfigError('Settings changed during install; retry');
    }
    renameSync(temp, file);
  } catch (error) {
    unlinkSync(temp);
    throw error;
  }
  return original ? `Installed; backup suffix .${id}.bak` : 'Installed new settings';
}
