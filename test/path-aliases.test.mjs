import test from 'node:test';
import assert from 'node:assert/strict';
import { linkSync, mkdirSync, opendirSync, statSync, symlinkSync, unlinkSync, utimesSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { sandbox } from '../test-support/sandbox.mjs';
import { preToolGuard, sensitivePath } from '../src/hooks/pre-tool.mjs';
import { defaults } from '../src/config.mjs';
import { protectedIdentity } from '../src/protected.mjs';

function check(cwd, tool_name, tool_input, interactive = false) {
  const result = preToolGuard({ cwd, tool_name, tool_input }, defaults, interactive);
  return result.hookSpecificOutput?.permissionDecision;
}

test('Grep glob/path and Bash reject equivalent protected glob spellings', t => {
  const { home } = sandbox(t);
  writeFileSync(join(home, '.npmrc'), 'synthetic');
  for (const pattern of ['[.]npmrc', '{.,}.npmrc', '\\.npmrc', '**/.npm?c', '**/[.]npmrc',
    '[.][n-p]pmrc', '.n[!q]mrc', '{src,other}/[.]npmrc', '.{env,npmrc}', '.s[s]h/config', 'file*.pem',
    '**/[.]env.test', '*.[p]em', 'foo.[k]ey']) {
    assert.ok(sensitivePath(pattern, [], home), pattern);
    assert.equal(check(home, 'Grep', { glob: pattern }), 'deny', pattern);
    assert.equal(check(home, 'Grep', { path: pattern }), 'deny', pattern);
    assert.equal(check(home, 'Bash', { command: `cat ${pattern}` }), 'deny', pattern);
  }
  assert.equal(check(home, 'Grep', { glob: '[.]npmrc' }, true), 'ask');
});

test('ordinary globs stay usable; unsafe, malformed and excessive expansions are sensitive', t => {
  const { home } = sandbox(t);
  for (const glob of ['*.md', 'src/**/*.js', '**/*.{ts,js}', 'test/[a-z]?*.mjs', 'file[0-9].txt', 'notes\\.txt']) {
    assert.equal(check(home, 'Grep', { glob }), undefined, glob);
    assert.equal(check(home, 'Bash', { command: `cat ${glob}` }), undefined, glob);
  }
  for (const glob of ['[abc', '[z-a]', '{src,other', 'file{one}.js', 'foo{bar[}]', '{a,b}'.repeat(12), 'abc\\']) {
    assert.equal(check(home, 'Grep', { glob }), 'deny', glob);
  }
});

test('glob candidates relative to the Grep root are checked after realpath resolution', t => {
  const { home } = sandbox(t);
  const root = join(home, 'project');
  mkdirSync(root);
  const ssh = join(home, '.ssh');
  mkdirSync(ssh);
  symlinkSync(ssh, join(root, 'alias'), process.platform === 'win32' ? 'junction' : 'dir');
  assert.equal(check(home, 'Grep', { path: root, glob: '[a]lias/config' }), 'deny');
});

test('hard link of .npmrc is denied by file identity while an ordinary file stays readable', t => {
  const { home, run } = sandbox(t);
  const source = join(home, '.npmrc');
  const alias = join(home, 'note.txt');
  writeFileSync(source, 'synthetic');
  linkSync(source, alias);
  writeFileSync(join(home, 'public.txt'), 'synthetic');
  linkSync(join(home, 'public.txt'), join(home, 'public-link.txt'));
  assert.equal(protectedIdentity(alias, home), 'sensitive');
  assert.equal(protectedIdentity(join(home, 'public-link.txt'), home), 'not-sensitive');
  const info = file => statSync(file, { bigint: true });
  assert.equal(info(source).ino, info(alias).ino);
  assert.equal(info(source).dev, info(alias).dev);
  for (const [file_path, expected] of [[source, 'deny'], [alias, 'deny'], ['public.txt', undefined], ['public-link.txt', undefined]]) {
    const input = { cwd: home, tool_name: 'Read', tool_input: { file_path } };
    const { stdout } = run(['hook', 'PreToolUse'], JSON.stringify(input));
    assert.equal(JSON.parse(stdout).hookSpecificOutput?.permissionDecision, expected);
  }
});

test('incomplete protected indexes return unknown and conservatively reject hard-link aliases', t => {
  const { home } = sandbox(t);
  const root = join(home, '.ssh');
  mkdirSync(root);
  for (let i = 0; i < 2005; i++) writeFileSync(join(root, `f${String(i).padStart(4, '0')}`), 'synthetic');
  const dir = opendirSync(root);
  let protectedFile;
  try {
    for (let i = 0; i <= 2000; i++) {
      const entry = dir.readSync();
      assert.ok(entry, 'the synthetic root must exceed the traversal budget');
      protectedFile = join(root, entry.name);
    }
  } finally {
    dir.closeSync();
  }
  const alias = join(home, 'budget-note.txt');
  linkSync(protectedFile, alias);
  const warnings = [];
  const original = console.error;
  console.error = message => warnings.push(String(message));
  let identity;
  try {
    identity = protectedIdentity(alias, home);
  } finally {
    console.error = original;
  }
  assert.equal(identity, 'unknown');
  assert.equal(warnings.length, 1);
  assert.ok(!warnings.some(line => line.includes('f20') || line.includes('budget-note')));
  assert.equal(sensitivePath(alias, [], home), true);
  assert.equal(sensitivePath(alias, [alias], home), true);
  assert.equal(check(home, 'Read', { file_path: alias }), 'deny');
  assert.equal(check(home, 'Read', { file_path: alias }, true), 'ask');
  // A degraded result must not survive as a cache entry. Once the same root
  // fits the budget, the previously unindexed target is found and denied by
  // identity rather than by uncertainty.
  const shrinking = opendirSync(root);
  let removed = 0;
  try {
    while (removed < 6) {
      const entry = shrinking.readSync();
      assert.ok(entry);
      const file = join(root, entry.name);
      if (file === protectedFile) continue;
      unlinkSync(file);
      removed++;
    }
  } finally {
    shrinking.closeSync();
  }
  assert.equal(protectedIdentity(alias, home), 'sensitive');
});

test('depth exhaustion warns and conservatively denies without revealing filenames', t => {
  const { home, run } = sandbox(t);
  const deep = join(home, '.ssh', 'private-id', 'b', 'c', 'd');
  mkdirSync(deep, { recursive: true });
  const alias = join(home, 'public.txt');
  writeFileSync(alias, 'synthetic');
  linkSync(alias, join(home, 'other.txt'));
  const input = { cwd: home, tool_name: 'Read', tool_input: { file_path: alias } };
  const { stdout, stderr } = run(['hook', 'PreToolUse'], JSON.stringify(input));
  assert.equal(JSON.parse(stdout).hookSpecificOutput?.permissionDecision, 'deny');
  assert.match(stderr, /limited hard-link coverage/);
  assert.ok(!stderr.includes(home) && !stderr.includes('private-id'));
});

test('nested sensitive-root identity cache invalidates when a parent directory changes', t => {
  const { home } = sandbox(t);
  const nested = join(home, '.ssh', 'a', 'b', 'c');
  mkdirSync(nested, { recursive: true });
  const alias = join(home, 'notes.txt');
  const protectedFile = join(nested, 'config');
  writeFileSync(alias, 'synthetic');
  linkSync(alias, join(home, 'unrelated.txt'));
  const saved = process.env[process.platform === 'win32' ? 'USERPROFILE' : 'HOME'];
  const key = process.platform === 'win32' ? 'USERPROFILE' : 'HOME';
  process.env[key] = home;
  t.after(() => { if (saved === undefined) delete process.env[key]; else process.env[key] = saved; });
  assert.equal(sensitivePath(alias, [], home), false);
  linkSync(alias, protectedFile);
  utimesSync(nested, 100, 100);
  assert.equal(sensitivePath(alias, [], home), true);
  assert.equal(check(home, 'Read', { file_path: alias }, true), 'ask');
  unlinkSync(protectedFile);
  utimesSync(nested, 101, 101);
  assert.equal(sensitivePath(alias, [], home), false);
});
