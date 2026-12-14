import { once } from 'node:events';
import { createServer } from 'node:http';
import { buffer } from 'node:stream/consumers';
import { createProxy } from '../src/proxy.mjs';
import { validateConfig } from '../src/config.mjs';

async function listen(server) {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return `http://127.0.0.1:${server.address().port}`;
}

export async function withPair(handler, run, overrides = {}, options = {}) {
  const upstream = createServer(async (req, res) => {
    try {
      await handler(req, res, await buffer(req));
    } catch {
      res.destroy();
    }
  });
  const logs = [];
  let proxy;
  try {
    const url = await listen(upstream);
    const { proxy: config } = validateConfig({ proxy: { upstream: url, ...overrides } });
    proxy = createProxy(config, { log: entry => logs.push(entry), ...options });
    await run(await listen(proxy), logs);
  } finally {
    for (const server of [proxy, upstream]) {
      server?.close();
      server?.closeAllConnections();
    }
  }
}
