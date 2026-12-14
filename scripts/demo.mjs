import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import assert from 'node:assert/strict';

const cli = fileURLToPath(new URL('../bin/claude-privacy.mjs', import.meta.url));
const home = mkdtempSync(join(tmpdir(), 'privacy-demo-'));
const sample = 'AKIA' + 'X'.repeat(16);
function run(event, fields) {
  const text = execFileSync(process.execPath, [cli, 'hook', event], {
    cwd: home, input: JSON.stringify({ hook_event_name: event, ...fields }), encoding: 'utf8',
    env: { HOME: home, USERPROFILE: home, PATH: process.env.PATH, SystemRoot: process.env.SystemRoot },
  });
  assert.ok(!text.includes(sample));
  return JSON.parse(text);
}
try {
  const prompt = run('UserPromptSubmit', { prompt: sample });
  assert.equal(prompt.decision, 'block');
  console.log(JSON.stringify(prompt));
  const post = run('PostToolUse', { tool_name: 'Bash',
    tool_response: { stdout: sample, stderr: '', interrupted: false, isImage: false } });
  const output = post.hookSpecificOutput;
  assert.ok(output?.updatedToolOutput?.stdout === '[REDACTED]' || output?.additionalContext?.includes('could not redact'));
  console.log(JSON.stringify(post));
} finally {
  rmSync(home, { recursive: true, force: true });
}
