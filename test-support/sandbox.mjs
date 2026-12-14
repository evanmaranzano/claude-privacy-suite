import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const cli = fileURLToPath(new URL('../bin/claude-privacy.mjs', import.meta.url));
export function sandbox(t) {
  const home = mkdtempSync(join(tmpdir(), 'privacy test '));
  t.after(() => rmSync(home, { recursive: true, force: true, maxRetries: 3 }));
  function run(args, input = '', env = {}, expectedStatus = 0) {
    const result = spawnSync(process.execPath, [cli, ...args], {
      input, encoding: 'utf8', cwd: home, timeout: 12000,
      env: { HOME: home, USERPROFILE: home, PATH: '', SystemRoot: process.env.SystemRoot, ...env },
    });
    assert.equal(result.status, expectedStatus);
    return result;
  }
  return { home, run };
}
