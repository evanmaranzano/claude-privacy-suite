import test from 'node:test';
import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { sandbox } from '../test-support/sandbox.mjs';
import { supportsReplacement } from '../src/client.mjs';
import { defaults, validateConfig } from '../src/config.mjs';
import { preToolGuard, sensitivePath } from '../src/hooks/pre-tool.mjs';
import { postToolGuard } from '../src/hooks/post-tool.mjs';
import { promptGuard } from '../src/hooks/prompt.mjs';

const fake = 'AKIA' + 'X'.repeat(16);
const events = ['UserPromptSubmit', 'PreToolUse', 'PostToolUse'];

function invoke(run, event, fields, env) {
  const input = typeof fields === 'string' ? fields : JSON.stringify({ hook_event_name: event, ...fields });
  const result = run(['hook', event], input, env);
  assert.ok(!(result.stdout + result.stderr).includes(fake));
  return JSON.parse(result.stdout);
}

test('prompt blocks by ID, suppresses original prompt, leaves benign prompts alone', t => {
  const { run } = sandbox(t);
  const blocked = invoke(run, events[0], { prompt: fake });
  assert.equal(blocked.decision, 'block');
  assert.match(blocked.reason, /aws-access-key/);
  assert.equal(blocked.hookSpecificOutput.suppressOriginalPrompt, true);
  assert.deepEqual(invoke(run, events[0], { prompt: 'hello' }), {});
  const pii = { prompt: 'foo@example.invalid' };
  assert.deepEqual(promptGuard(pii, defaults), {});
  assert.match(promptGuard(pii, validateConfig({ rules: { pii: true } })).systemMessage, /pii-email/);
});

test('paths handle Windows drives, aliases, dot segments, allowlist and ordinary nearby names', () => {
  for (const path of ['C:\\home\\.SSH\\config', '~/.aws/credentials', 'a/b/../.env.local', '/usr/x.key',
    '/a/.env', 'C:/a/.env. ', '.npmrc', '/tmp/.kube/config', 'foo.pem', 'credentials.json']) {
    assert.ok(sensitivePath(path), path);
  }
  for (const path of ['a.env', 'project/.envrc', '/a/file.key.md', '/src/.ssh-example/doc']) {
    assert.ok(!sensitivePath(path), path);
  }
  for (const path of ['C:.env', '\\\\server\\share', '//server/share', '/dev/null']) {
    assert.ok(sensitivePath(path), path);
  }
  assert.ok(!sensitivePath('./.env', ['/repo/.env'], '/repo'));
  assert.ok(sensitivePath('./.env', ['/repo/.env'], '/other'));
});

test('path expansion and canonicalization handle untrusted literal names without blocking the whole cwd', () => {
  assert.equal(sensitivePath('~/../.ssh'), true);
  assert.equal(sensitivePath('~/../.ssh'), true);
  assert.equal(sensitivePath('.env/**'), true);
  assert.equal(sensitivePath('name?.md'), false);
});

test('pre-tool asks only for interactive paths; denies in -p, CI and unknown contexts', t => {
  const { run } = sandbox(t);
  const read = { tool_name: 'Read', tool_input: { file_path: '.env' }, permission_mode: 'default' };
  const cli = { CLAUDE_CODE_ENTRYPOINT: 'cli' };
  const decide = (fields, env) => invoke(run, events[1], fields, env).hookSpecificOutput?.permissionDecision;
  assert.equal(decide(read, cli), 'ask');
  for (const env of [{}, { CLAUDE_CODE_ENTRYPOINT: 'sdk-cli' }, { ...cli, CI: 'true' }]) {
    assert.equal(decide(read, env), 'deny');
  }
  assert.equal(decide({ ...read, permission_mode: 'dontAsk' }, cli), 'deny');
  assert.equal(decide({ tool_name: 'Grep', tool_input: { glob: '.env*' } }, cli), 'ask');
  assert.equal(decide({ tool_name: 'Grep', tool_input: { path: '~/.ssh', pattern: 'test' } }, cli), 'ask');
  assert.deepEqual(invoke(run, events[1], { tool_name: 'Read', tool_input: { file_path: 'ok.md' } }), {});
});

test('Bash policy handles paths, compound commands and secrets without echo', () => {
  function decide(command, config = defaults) {
    const result = preToolGuard({ tool_name: 'Bash', tool_input: { command } }, config, true);
    assert.ok(!JSON.stringify(result).includes(fake));
    return result.hookSpecificOutput?.permissionDecision;
  }
  for (const command of ['env', '/usr/bin/printenv', 'pwd; printenv', 'pwd && env | sort', 'echo ' + fake]) {
    assert.equal(decide(command), 'deny');
  }
  for (const command of ['cat "C:\\Test Files\\.env"', 'less ~/.ssh/config', 'cat <.env']) {
    assert.equal(decide(command), 'ask');
  }
  assert.equal(decide('node --version'), undefined);
  assert.equal(decide('env', validateConfig({ mode: 'advise' })), undefined);
});

test('post preserves structured output types; warns on unsupported clients and error', t => {
  assert.ok(supportsReplacement('2.1.121'));
  assert.ok(!supportsReplacement('2.1.120'));
  const tool_response = { stdout: fake, stderr: '', interrupted: false, isImage: false,
    nested: [0, null, { api_key: 'X'.repeat(23), [fake]: fake }] };
  const result = postToolGuard({ tool_response }, defaults, () => true);
  assert.deepEqual(result.hookSpecificOutput.updatedToolOutput, {
    stdout: '[REDACTED]', stderr: '', interrupted: false, isImage: false,
    nested: [0, null, { api_key: '[REDACTED]', '[REDACTED]': '[REDACTED]' }],
  });
  const { run } = sandbox(t);
  const unsupported = invoke(run, events[2], { tool_response });
  assert.match(unsupported.hookSpecificOutput.additionalContext, /could not redact/);
  assert.deepEqual(invoke(run, events[2], { tool_response: 'clean' }), {});
});

test('policy modes, deny command configuration and disabling replacement do not fabricate approval', () => {
  const config = validateConfig({ tools: { sensitivePaths: 'deny', denyCommands: ['whoami'] }, output: { redact: false } });
  const check = tool_input => preToolGuard({ tool_name: 'Bash', tool_input }, config, true);
  assert.equal(check({ command: 'cat ~/.aws/config' }).hookSpecificOutput.permissionDecision, 'deny');
  assert.equal(check({ command: 'whoami' }).hookSpecificOutput.permissionDecision, 'deny');
  assert.deepEqual(check({ command: 'env' }), {});
  assert.match(postToolGuard({ tool_response: fake }, config, () => true).hookSpecificOutput.additionalContext,
    /could not redact/);
});

test('malformed stdin, event mismatch and config errors fail closed or warn, with no echoed data', t => {
  const { run, home } = sandbox(t);
  function check(fields) {
    assert.equal(invoke(run, events[0], fields).decision, 'block');
    assert.equal(invoke(run, events[1], fields).hookSpecificOutput.permissionDecision, 'deny');
    assert.match(invoke(run, events[2], fields).hookSpecificOutput.additionalContext, /could not redact/);
  }
  check('{' + fake);
  check({ hook_event_name: 'mismatch' });
  run(['init']);
  writeFileSync(join(home, '.claude-privacy', 'config.json'), '{' + fake);
  check({ prompt: 'ok', tool_name: 'Read', tool_input: { file_path: 'a' }, tool_response: 'ok' });
});
