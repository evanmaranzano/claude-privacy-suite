import test from 'node:test';
import assert from 'node:assert/strict';
import { request } from 'node:http';
import { withPair } from '../scripts/loopback.mjs';

const post = (url, body, headers) => fetch(url, { method: 'POST', body, headers });

test('strip on Messages and count_tokens; keep sibling fields, URL and unrelated headers', async () => {
  const seen = [];
  await withPair((req, res, body) => {
    seen.push({ url: req.url, bytes: body.length, fields: JSON.parse(body), headers: req.headers });
    res.writeHead(201).end();
  }, async (base, logs) => {
    for (const path of ['/v1/messages?beta=true', '/v1/messages/count_tokens?key=private-query']) {
      const response = await post(base + path, JSON.stringify({
        metadata: { user_id: 'private-id', account: 1, keep: '字' }, messages: ['private-body'],
      }), { 'X-Omit': 'private-value', 'X-Preserve': 'private-header', 'Content-Type': 'application/json; charset=utf-8' });
      assert.equal(response.status, 201);
      const last = seen.at(-1);
      assert.equal(last.url, path);
      assert.deepEqual(last.fields, { metadata: { keep: '字' }, messages: ['private-body'] });
      assert.equal(+last.headers['content-length'], last.bytes);
      assert.equal(last.headers['x-omit'], undefined);
      assert.equal(last.headers['x-preserve'], 'private-header');
    }
    assert.equal(logs.length, 2);
    assert.ok(!JSON.stringify(logs).includes('private'));
  }, { stripHeaders: ['X-OMIT'], stripMetadata: ['user_id', 'account'] });
});

test('Messages subpaths, batches and empty metadata are minimized even without a JSON header', async () => {
  let received;
  await withPair((req, res, body) => { received = JSON.parse(body); res.end(); }, async base => {
    const item = { metadata: { user_id: null } };
    await post(base + '/v1/messages/batches', JSON.stringify({ ...item, requests: [{ params: item }] }));
    assert.deepEqual(received, { requests: [{ params: {} }] });
    await post(base + '/v1/%6dessages/', '{"metadata":{}}');
    assert.deepEqual(received, {});
  });
});

test('non-Messages bodies pass through byte-identical, unknown paths not written to logs', async () => {
  const bytes = Buffer.from([255, 0, 13, 10]);
  await withPair((req, res, body) => res.end(body), async (base, logs) => {
    const res = await post(base + '/v1/files/private-name', bytes);
    assert.deepEqual(Buffer.from(await res.arrayBuffer()), bytes);
    assert.ok(!JSON.stringify(logs).includes('private-name'));
  });
});

test('SSE first chunk arrives before upstream is allowed to finish', { timeout: 5000 }, async () => {
  let finish;
  await withPair((req, res) => {
    res.writeHead(200, { 'content-type': 'text/event-stream' });
    finish = () => res.end('data: last\n\n');
    res.write('data: first\n\n');
  }, async base => {
    const res = await post(base + '/v1/messages', '{}');
    const reader = res.body.getReader();
    assert.equal(Buffer.from((await reader.read()).value).toString(), 'data: first\n\n');
    finish();
    assert.equal(Buffer.from((await reader.read()).value).toString(), 'data: last\n\n');
    assert.ok((await reader.read()).done);
  });
});

test('malformed, non-object, compressed or invalid UTF-8 Messages never reach upstream', async () => {
  let calls = 0;
  await withPair((req, res) => { calls++; res.end(); }, async (base, logs) => {
    for (const body of ['{bad', '[]', '{"metadata":false}', Buffer.from([123, 34, 255, 34, 58, 49, 125])]) {
      assert.equal((await post(base + '/v1/messages', body)).status, 502);
    }
    assert.equal((await post(base + '/v1/messages', '{}', { 'content-encoding': 'gzip' })).status, 502);
    assert.equal(calls, 0);
    assert.ok(!JSON.stringify(logs).includes('{bad'));
  });
});

test('re-parsing rejects reintroduced fields, without sending original or transformed bytes', async () => {
  let calls = 0;
  await withPair((req, res) => { calls++; res.end(); }, async base => {
    assert.equal((await post(base + '/v1/messages', '{"metadata":{"user_id":123}}')).status, 502);
    assert.equal(calls, 0);
  }, {}, { serialize: () => '{"metadata":{"user_id":"reappeared"}}' });
});

test('explicit fail-open forwards original after parse error but still strips headers and warns', async () => {
  let stripped = false;
  await withPair((req, res, body) => {
    stripped = !('x-anthropic-billing-header' in req.headers);
    res.end(body);
  }, async (base, logs) => {
    const res = await post(base + '/v1/messages', '{bad', { 'x-anthropic-billing-header': 'drop' });
    assert.equal(await res.text(), '{bad');
    assert.ok(stripped);
    assert.ok(logs[0].transforms.includes('fail-open'));
  }, { failClosed: false });
});

test('upstream reset returns 502 without disclosing the request', async () => {
  await withPair(req => req.socket.destroy(), async (base, logs) => {
    const res = await post(base + '/v1/messages', '{"prompt":"private"}');
    assert.equal(res.status, 502);
    assert.equal(await res.text(), '');
    assert.ok(!JSON.stringify(logs).includes('private'));
  });
});

test('413 for declared and chunked overflow even when failClosed=false; exact limit accepted', async () => {
  let calls = 0;
  await withPair((req, res) => { calls++; res.end(); }, async base => {
    assert.equal((await post(base + '/any', '12345')).status, 413);
    const status = await new Promise((resolve, reject) => {
      const req = request(base + '/any', { method: 'POST' }, res => { res.resume(); resolve(res.statusCode); });
      req.on('error', reject);
      req.write('1234');
      req.end('5');
    });
    assert.equal(status, 413);
    assert.equal(calls, 0);
    assert.equal((await post(base + '/any', '1234')).status, 200);
    assert.equal(calls, 1);
  }, { maxBodyBytes: 4, failClosed: false });
});
