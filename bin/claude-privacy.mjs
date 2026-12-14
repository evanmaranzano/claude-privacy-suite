#!/usr/bin/env node
import { homedir } from 'node:os';
import { join } from 'node:path';
import { parseArgs } from 'node:util';
import { existsSync } from 'node:fs';
import { ConfigError, configPath, initConfig, loadConfig } from '../src/config.mjs';
import { atLeast, clientVersion, supportsReplacement } from '../src/client.mjs';
import { install } from '../src/install.mjs';
import { createProxy } from '../src/proxy.mjs';
import { block, promptGuard } from '../src/hooks/prompt.mjs';
import { decision, preToolGuard } from '../src/hooks/pre-tool.mjs';
import { postToolGuard, warning } from '../src/hooks/post-tool.mjs';

const help = `claude-privacy init | doctor | proxy
claude-privacy install [--settings FILE] [--dry-run | --write]
claude-privacy hook UserPromptSubmit|PreToolUse|PostToolUse`;

async function hook(event) {
  const guards = { UserPromptSubmit: promptGuard, PreToolUse: preToolGuard, PostToolUse: postToolGuard };
  if (!Object.hasOwn(guards, event)) throw new ConfigError(help);
  let output;
  try {
    const chunks = [];
    let length = 0;
    for await (const chunk of process.stdin) {
      length += chunk.length;
      if (length > 32 * 1024 * 1024) throw new Error();
      chunks.push(chunk);
    }
    const input = JSON.parse(new TextDecoder('utf8', { fatal: true }).decode(Buffer.concat(chunks)));
    if (!input || (input.hook_event_name !== undefined && input.hook_event_name !== event)) throw new Error();
    const config = loadConfig();
    const result = guards[event](input, config, event === 'PostToolUse' ? supportsReplacement : undefined);
    output = JSON.stringify(result);
  } catch {
    console.error('Privacy guard failed; check event JSON, size and user configuration');
    const reason = 'Privacy scan failed';
    output = JSON.stringify(event === 'UserPromptSubmit' ? block(reason) :
      event === 'PreToolUse' ? decision('deny', reason) : warning(reason));
  }
  process.stdout.write(output + '\n');
}

function doctor() {
  console.log(`${Number(process.versions.node.split('.')[0]) >= 22 ? 'OK' : 'FAIL'} Node ${process.version}`);
  const version = clientVersion();
  console.log(version ? `OK Claude Code ${version}` : 'WARN Claude Code version unknown');
  console.log(supportsReplacement(version || '') ? 'OK updatedToolOutput available' : 'WARN no confirmed output replacement; do not rely on hook warnings');
  console.log(atLeast(version, 295) ? 'OK exec hooks and onFailure supported' : 'WARN hook templates need Claude Code 2.1.295+');
  const config = loadConfig();
  console.log(`OK config: ${existsSync(configPath) ? 'user' : 'defaults'}; mode=${config.mode}; pii=${config.rules.pii}`);
  console.log(`OK loopback listen ${config.proxy.listen}; upstream URL validated (${new URL(config.proxy.upstream).protocol})`);
  console.log(`OK proxy policy: verify metadata.user_id; ${config.proxy.stripHeaders.length} header rules`);
  console.log(config.proxy.failClosed ? 'OK failClosed' : 'WARN unverified metadata may be forwarded');
  console.log(config.proxy.scanSecrets ? 'OK outbound secret scan' : 'WARN outbound secret scan disabled');
  if (config.mode === 'advise' || !config.output.redact) console.log('WARN output redaction disabled');
  console.log('INFO offline checks only; settings, routing and upstream reachability not inspected');
}

async function main([command, ...args]) {
  if (command === 'hook' && args.length === 1) return hook(args[0]);
  if (command === 'install') {
    const { values } = parseArgs({ args, options: {
      write: { type: 'boolean' }, 'dry-run': { type: 'boolean' }, settings: { type: 'string' },
    } });
    if ((values.write && values['dry-run']) || values.settings === '') throw new ConfigError(help);
    const file = values.settings ?? (values.write ? join(homedir(), '.claude', 'settings.json') : undefined);
    console.log(install(file, loadConfig().proxy.listen, values.write));
    return;
  }
  if (args.length) throw new ConfigError(help);
  switch (command) {
    case undefined: case '--help': case '-h': return console.log(help);
    case 'doctor': return doctor();
    case 'init':
      initConfig();
      return console.log('Created ~/.claude-privacy/config.json');
    case 'proxy': {
      const { proxy } = loadConfig();
      const server = createProxy(proxy);
      server.on('error', () => { console.error('Proxy listener failed; check loopback port'); process.exitCode = 1; });
      server.listen(Number(proxy.listen.split(':')[1]), '127.0.0.1');
      return;
    }
    default: throw new ConfigError(help);
  }
}

main(process.argv.slice(2)).catch(error => {
  console.error(error instanceof ConfigError ? error.message :
    error.code === 'EEXIST' ? 'File exists; refusing to overwrite' :
      error.code?.startsWith('ERR_PARSE_ARGS') ? help : 'Operation failed; check file permissions and configuration');
  process.exitCode = 1;
});
