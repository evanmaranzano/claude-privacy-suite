import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { clientExecutable } from '../src/client.mjs';
import { preScanLimit } from '../src/hooks/pre-tool.mjs';
import { mergeSettings } from '../src/install.mjs';
import { withPair } from './loopback.mjs';

const client = clientExecutable();
assert.ok(client, 'Native Claude Code not found on PATH');
const dir = mkdtempSync(join(tmpdir(), 'privacy client '));
const settings = join(dir, 'settings.json');
const fixture = join(dir, 'note.txt');
const synthetic = 'AKIA' + 'X'.repeat(16);
const marker = 'LOOPBACK_OK';
const fallback = process.argv.includes('--fallback');
const probe = fallback || process.argv.includes('--hooks');
const prefixFile = join(dir, 'small.txt');
const filler = 'ordinary text\n';
const offset = Math.ceil(preScanLimit / Buffer.byteLength(filler)) + 1;
const padding = filler.repeat(offset - 1);
const refusal = new AbortController();
let prefixDenied = false;
let stage = 'echo';
let messages = 0;
let clean = true;
let replacement = false;
let denial = false;

function reply(res, data, block) {
  const stop_reason = block.type === 'text' ? 'end_turn' : 'tool_use';
  const start = {
    id: `msg_local_${messages}`, type: 'message', role: 'assistant', model: data.model,
    content: [], stop_reason: null, stop_sequence: null, usage: { input_tokens: 20, output_tokens: 1 },
  };
  if (!data.stream) {
    res.writeHead(200, { 'content-type': 'application/json' });
    return res.end(JSON.stringify({ ...start, content: [block], stop_reason }));
  }
  res.writeHead(200, { 'content-type': 'text/event-stream' });
  function emit(type, fields = {}) {
    res.write(`event: ${type}\ndata: ${JSON.stringify({ type, ...fields })}\n\n`);
  }
  const tool = block.type === 'tool_use';
  emit('message_start', { message: start });
  emit('content_block_start', { index: 0, content_block: tool ? { ...block, input: {} } : { type: 'text', text: '' } });
  emit('content_block_delta', { index: 0, delta: tool ?
    { type: 'input_json_delta', partial_json: JSON.stringify(block.input) } : { type: 'text_delta', text: block.text } });
  emit('content_block_stop', { index: 0 });
  emit('message_delta', { delta: { stop_reason, stop_sequence: null }, usage: { output_tokens: 5 } });
  emit('message_stop');
  res.end();
}

function upstream(req, res, bytes) {
  if (!req.url.startsWith('/v1/messages')) return res.writeHead(404).end();
  const data = JSON.parse(bytes);
  clean &&= !Object.hasOwn(data.metadata ?? {}, 'user_id') && !JSON.stringify(data).includes(synthetic);
  if (req.url.includes('/count_tokens')) {
    return res.writeHead(200, { 'content-type': 'application/json' }).end('{"input_tokens":20}');
  }
  messages++;
  if (stage === 'read' && messages === 1) {
    // Read a single line beyond the pre-scan window so PostToolUse and the
    // outbound scan are exercised independently of prefix blocking.
    return reply(res, data, { type: 'tool_use', id: 'toolu_local', name: 'Read',
      input: { file_path: fixture, offset, limit: 1 } });
  }
  if (stage === 'read' && messages === 2) {
    replacement = bytes.includes('[REDACTED]');
    return reply(res, data, { type: 'tool_use', id: 'toolu_prefix', name: 'Read', input: { file_path: prefixFile } });
  }
  if (stage === 'read' && messages === 3) {
    prefixDenied = bytes.includes('Privacy: secret found in Read prefix');
    return reply(res, data, { type: 'tool_use', id: 'toolu_sensitive', name: 'Read',
      input: { file_path: join(dir, '.env') } });
  }
  denial = bytes.includes('Privacy: sensitive path');
  reply(res, data, { type: 'text', text: marker });
}

async function run(base, logs) {
  const config = mergeSettings({}, new URL(base).host);
  writeFileSync(settings, JSON.stringify(config), { mode: 0o600 });
  if (probe) {
    writeFileSync(prefixFile, synthetic, { mode: 0o600 });
    writeFileSync(fixture, padding + synthetic, { mode: 0o600 });
  }
  // Only inherit what is necessary to launch a native client, never a provider,
  // proxy, credentials, Node preload script or user configuration override.
  const env = {};
  for (const key of ['PATH', 'SystemRoot', 'ComSpec', 'PATHEXT', 'WINDIR', 'LANG']) {
    if (process.env[key]) env[key] = process.env[key];
  }
  Object.assign(env, config.env, {
    HOME: dir, USERPROFILE: dir, APPDATA: dir, LOCALAPPDATA: dir, TMP: dir, TEMP: dir, TMPDIR: dir,
    CLAUDE_CONFIG_DIR: join(dir, '.claude'), ANTHROPIC_API_KEY: 'local-' + crypto.randomUUID(),
    NO_PROXY: '127.0.0.1,localhost',
  });
  // The client and hook launch by absolute path, but the hook cannot discover
  // the client's version. Stop after the verified refusal instead of retrying.
  if (fallback) env.PATH = dir;
  async function invoke(prompt) {
    const args = ['-p', prompt, probe ? '--restricted' : '--bare', '--settings', settings,
      '--setting-sources', 'user', '--strict-mcp-config', '--no-session-persistence',
      '--tools', probe ? 'Read' : '', '--model', 'claude-opus-5-5'];
    try {
      const pending = promisify(execFile)(client, args, { cwd: dir, env, timeout: 45000, windowsHide: true });
      pending.child.stdin.end();
      if (fallback && stage === 'read') {
        const rejected = () => logs.some(log => log.status === 502 && log.sentBytes === 0 && log.transforms.includes('reject-secret'));
        const stop = setInterval(() => { if (rejected()) refusal.abort(); }, 100);
        try { await pending; }
        catch (error) {
          if (!rejected() || !error.killed) throw error;
        } finally { clearInterval(stop); }
        assert.ok(rejected() && clean && messages === 1 && !JSON.stringify(logs).includes(synthetic));
        return;
      }
      return await pending;
    } catch (error) {
      throw new Error(`Claude Code failed (exit ${error.code}, requests ${messages})`);
    }
  }
  if (probe) {
    stage = 'block';
    const blocked = await invoke(synthetic);
    const text = blocked.stdout + blocked.stderr;
    assert.ok(messages === 0 && text.includes('aws-access-key') && !text.includes(synthetic),
      'Expected a prompt block without echo or upstream Messages');
    console.log('PASS UserPromptSubmit: blocked without echo or upstream Messages');
    stage = 'read';
  }
  const output = await invoke('Local check');
  if (fallback) {
    console.log('PASS no Claude on hook PATH: proxy 502 reject-secret; one clean inference upstream, no secret forwarded');
    return;
  }
  assert.ok(messages > 0 && clean, 'Expected minimized Messages traffic through the local proxy');
  assert.ok(output.stdout.trim() === marker, 'Claude Code did not return the expected response');
  console.log(`PASS claude -p: ${marker} (local Messages; no metadata.user_id)`);
  if (probe) {
    assert.ok(messages >= 2 && replacement, 'Expected redacted Read result in follow-up request');
    console.log('PASS Read result: replacement observed on the next Messages request');
    assert.ok(messages >= 3 && prefixDenied, 'Expected denial on secret in Read prefix');
    console.log('PASS PreToolUse: secret in ordinary file denied before Read');
    assert.ok(messages >= 4 && denial, 'Expected denial on sensitive path');
    console.log('PASS PreToolUse: sensitive Read denied in print mode');
  }
}

try {
  await withPair(upstream, run, {}, { signal: refusal.signal });
} finally {
  rmSync(dir, { force: true, recursive: true, maxRetries: 3 });
}
