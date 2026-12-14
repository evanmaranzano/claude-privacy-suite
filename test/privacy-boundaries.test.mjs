import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdirSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { withPair } from '../scripts/loopback.mjs';
import { sandbox } from '../test-support/sandbox.mjs';
import { validateConfig } from '../src/config.mjs';

const secret = 'AKIA' + 'Z'.repeat(16);
const read = file_path => ({ tool_name: 'Read', tool_input: { file_path } });
const post = (base, body, path = '/v1/messages') => fetch(base + path, {
  method: 'POST', headers: { 'Content-Type': 'application/json' }, body,
});

function check(run, fields, env = {}) {
  const result = run(['hook', 'PreToolUse'], JSON.stringify(fields), env);
  assert.ok(!(result.stdout + result.stderr).includes(secret));
  return JSON.parse(result.stdout).hookSpecificOutput?.permissionDecision;
}

test('no Claude on PATH: missing replacement cannot leak a Read or Grep result through the proxy', async t => {
  const { run } = sandbox(t);
  let hits = 0;
  await withPair((req, res) => { hits++; res.end(); }, async (base, logs) => {
    for (const tool_name of ['Read', 'Grep']) {
      const result = run(['hook', 'PostToolUse'], JSON.stringify({ tool_name, tool_response: secret }), { PATH: '' });
      assert.ok(!(result.stdout + result.stderr).includes(secret));
      const { hookSpecificOutput: output } = JSON.parse(result.stdout);
      assert.equal(output.updatedToolOutput, undefined);
      assert.match(output.additionalContext, /could not redact/);
      const body = JSON.stringify({ messages: [{ role: 'user', content: [
        { type: 'tool_result', content: [{ type: 'text', text: output.updatedToolOutput ?? secret }] },
      ] }] });
      const res = await post(base, body);
      assert.equal(res.status, 502);
      assert.equal(await res.text(), '');
    }
    assert.equal(hits, 0);
    assert.ok(logs.length === 2 && logs.every(log => log.sentBytes === 0 && log.transforms.includes('reject-secret')));
    assert.ok(!JSON.stringify(logs).includes(secret));
  });
});

test('outbound secret scan covers escaped JSON, other routes and fail-open metadata errors', async () => {
  let hits = 0;
  await withPair((req, res) => { hits++; res.end(); }, async base => {
    const cases = [
      ['{"text":"\\u0041' + secret.slice(1) + '"}'],
      [JSON.stringify({ system: `key = "${'Y'.repeat(21)}"` })],
      [JSON.stringify({ data: { api_key: 'A'.repeat(32) } })],
      [secret, '/v1/files'],
      ['{"bad":' + secret],
      [JSON.stringify({ message: secret }), '/v1/messages/count_tokens'],
    ];
    for (const [body, path] of cases) assert.equal((await post(base, body, path)).status, 502);
    assert.equal(hits, 0);
    assert.equal((await post(base, JSON.stringify({ metadata: { user_id: secret } }))).status, 200);
    assert.equal(hits, 1);
  }, { failClosed: false });
});

test('only a boolean opt-out disables the outbound scan', async () => {
  assert.equal(validateConfig({}).proxy.scanSecrets, true);
  assert.throws(() => validateConfig({ proxy: { scanSecrets: 'false' } }), /scanSecrets/);
  let received = false;
  await withPair((req, res, body) => { received = body.includes(secret); res.end(); }, async base => {
    assert.equal((await post(base, JSON.stringify({ text: secret }))).status, 200);
    assert.ok(received);
  }, { scanSecrets: false });
});

test('Read pre-scan rejects a secret at an ordinary path using event cwd, with a bounded prefix', t => {
  const { home, run } = sandbox(t);
  const cwd = join(home, 'project');
  mkdirSync(cwd);
  const file = join(cwd, 'notes.txt');
  const input = { ...read('notes.txt'), cwd };
  writeFileSync(file, 'text\n' + secret);
  assert.equal(check(run, input), 'deny');
  assert.equal(check(run, input, { CLAUDE_CODE_ENTRYPOINT: 'cli' }), 'deny');
  writeFileSync(file, 'a'.repeat(256 * 1024) + '\n' + secret);
  assert.equal(check(run, input), undefined);
  writeFileSync(file, 'ordinary text');
  assert.equal(check(run, input), undefined);
});

test('junction or symlink cannot conceal a sensitive ancestor, even for missing children or expanded paths', t => {
  const { home, run } = sandbox(t);
  const root = join(home, 'private', '.ssh');
  const alias = join(home, 'innocent');
  mkdirSync(root, { recursive: true });
  writeFileSync(join(root, 'config'), 'ordinary text');
  symlinkSync(root, alias, process.platform === 'win32' ? 'junction' : 'dir');
  const env = { FIXTURE_DIR: alias };
  for (const path of [join(alias, 'config'), join(alias, 'missing', 'child'), '~/innocent/config',
    '$FIXTURE_DIR/config', '${FIXTURE_DIR}/config', '%FIXTURE_DIR%/config', '$env:FIXTURE_DIR/config']) {
    assert.equal(check(run, read(path), env), 'deny');
  }
  assert.equal(check(run, { tool_name: 'Grep', tool_input: { path: alias, pattern: 'test' } }), 'deny');
  assert.equal(check(run, { tool_name: 'Bash', tool_input: { command: 'cat innocent/config' } }), 'deny');
  assert.equal(check(run, read(join(alias, 'config')), { CLAUDE_CODE_ENTRYPOINT: 'cli' }), 'ask');
  run(['init']);
  writeFileSync(join(home, '.claude-privacy', 'config.json'), JSON.stringify({ tools: { allowPaths: [join(root, 'config')] } }));
  assert.equal(check(run, read(join(alias, 'config'))), undefined);
  assert.equal(check(run, read(join(alias, 'other'))), 'deny');
});

test('drive-relative paths are sensitive before canonicalization for all guarded tools', t => {
  const { run } = sandbox(t);
  for (const fields of [read('C:.env'), read('d:ordinary.txt'),
    { tool_name: 'Grep', tool_input: { path: 'C:config' } },
    { tool_name: 'Bash', tool_input: { command: 'cat C:.env' } }]) {
    assert.equal(check(run, fields), 'deny');
  }
});
