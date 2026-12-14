import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { sandbox } from '../test-support/sandbox.mjs';
import { defaults, validateConfig } from '../src/config.mjs';

const read = file => JSON.parse(readFileSync(file, 'utf8'));

test('partial config inherits policy, validation rejects unknowns and unsafe endpoints without echo', () => {
  const value = validateConfig({ rules: { pii: true }, proxy: { upstream: 'https://example.invalid/api' } });
  assert.equal(value.proxy.maxBodyBytes, 33554432);
  assert.equal(value.proxy.failClosed, true);
  assert.equal(value.tools.sensitivePaths, 'ask');
  assert.deepEqual(validateConfig({}), defaults);
  const bad = [null, [], { version: 2 }, { mode: 'other' }, { tools: [] }, { prompt: { secrets: false } },
    { tools: { denyCommands: [null] } }, { rules: { extra: ['pattern'] } }, { output: { fallback: 'allow' } },
    ...[{ listen: '0.0.0.0:1234' }, { listen: '127.0.0.1:0' }, { listen: '127.0.0.1:65536' },
      { upstream: 'http://localhost:3426' }, { upstream: 'ftp://example.invalid' }, { maxBodyBytes: 0 },
      { upstream: 'https://ignored:private@example.invalid' }, { stripHeaders: ['header\nx'] },
      { stripMetadata: [] }, { failClosed: 0 }, { maxBodyBytes: 33554433 }, { private: true }].map(proxy => ({ proxy }))];
  for (const item of bad) assert.throws(() => validateConfig(item), e => e.message && !e.message.includes('private'));
});

test('init is user-only and exclusive; project config cannot change hook policy', t => {
  const { run, home } = sandbox(t);
  const user = join(home, '.claude-privacy', 'config.json');
  writeFileSync(join(home, '.claude-privacy.json'), '{"mode":"advise"}');
  assert.match(run(['doctor']).stdout, /defaults; mode=enforce/);
  run(['init']);
  assert.deepEqual(read(user), defaults);
  writeFileSync(user, '{"mode":"advise"}');
  run(['init'], '', {}, 1);
  assert.match(run(['doctor']).stdout, /user; mode=advise/);
});

test('install dry-run, atomic validated backup, preserved values/hooks and idempotence', t => {
  const { run, home } = sandbox(t);
  const file = join(home, 'temp settings.json');
  const original = JSON.stringify({ env: { CUSTOM: 'private-value' }, extra: true,
    hooks: { PreToolUse: [{ matcher: 'Task', hooks: [{ type: 'command', command: 'existing' }] }] } });
  writeFileSync(file, original);
  const args = ['install', '--settings', file];
  for (const flags of [[], ['--dry-run']]) {
    assert.ok(!run([...args, ...flags]).stdout.includes('private-value'));
    assert.deepEqual(readdirSync(home), ['temp settings.json']);
    assert.equal(readFileSync(file, 'utf8'), original);
  }
  run([...args, '--dry-run', '--write'], '', {}, 1);
  run([...args, '--write']);
  const installed = read(file);
  assert.equal(installed.env.CUSTOM, 'private-value');
  assert.equal(installed.env.ANTHROPIC_BASE_URL, 'http://127.0.0.1:3426');
  assert.equal(installed.env.CLAUDE_CODE_ATTRIBUTION_HEADER, '0');
  assert.equal(installed.extra, true);
  assert.equal(installed.hooks.PreToolUse.length, 2);
  assert.equal(installed.hooks.PreToolUse[0].matcher, 'Task');
  for (const event of ['UserPromptSubmit', 'PreToolUse', 'PostToolUse']) {
    const spec = installed.hooks[event].at(-1).hooks[0];
    assert.equal(spec.command, process.execPath);
    assert.ok(existsSync(spec.args[0]));
    assert.deepEqual(spec.args.slice(1), ['hook', event]);
  }
  assert.match(run([...args, '--write']).stdout, /unchanged/);
  const backups = readdirSync(home).filter(name => name.endsWith('.bak'));
  assert.equal(backups.length, 1);
  assert.equal(readFileSync(join(home, backups[0]), 'utf8'), original);
});

test('new custom settings file uses configured listen port without creating a backup', t => {
  const { run, home } = sandbox(t);
  run(['init']);
  writeFileSync(join(home, '.claude-privacy', 'config.json'), '{"proxy":{"listen":"127.0.0.1:53426"}}');
  const file = join(home, 'settings.json');
  run(['install', '--settings', file, '--write']);
  assert.equal(read(file).env.ANTHROPIC_BASE_URL, 'http://127.0.0.1:53426');
  assert.equal(readdirSync(home).filter(name => name.endsWith('.bak')).length, 0);
});

test('default target requires --write; bad JSON or invalid hook groups never overwritten', t => {
  const { run, home } = sandbox(t);
  run(['install']);
  assert.ok(!existsSync(join(home, '.claude')));
  const file = join(home, 'temp.json');
  for (const bad of ['{private-invalid-json', 'null', '{"hooks":{"PreToolUse":"private"}}', '{"hooks":{"PreToolUse":null}}']) {
    writeFileSync(file, bad);
    const result = run(['install', '--write', '--settings', file], '', {}, 1);
    assert.ok(!result.stderr.includes('private'));
    assert.equal(readFileSync(file, 'utf8'), bad);
    assert.deepEqual(readdirSync(home), ['temp.json']);
  }
});
