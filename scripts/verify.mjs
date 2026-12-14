import assert from 'node:assert/strict';
import { withPair } from './loopback.mjs';

const reply = Buffer.from('event: message\r\ndata: 局域网\r\n\r\ndata: [DONE]\n\n');
let verified = false;
await withPair((req, res, bytes) => {
  const data = JSON.parse(bytes);
  verified = !('metadata' in data) && !('x-anthropic-billing-header' in req.headers) &&
    data.stream === true && req.url === '/v1/messages?beta=true';
  res.writeHead(200, { 'content-type': 'text/event-stream' });
  res.write(reply.subarray(0, 12));
  res.end(reply.subarray(12));
}, async base => {
  const response = await fetch(base + '/v1/messages?beta=true', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Anthropic-Billing-Header': 'synthetic' },
    body: JSON.stringify({ metadata: { user_id: 'local-only' }, stream: true }),
  });
  assert.equal(response.status, 200);
  assert.ok(verified, 'upstream minimization check failed');
  console.log('PASS upstream: metadata.user_id, empty metadata and configured header absent');
  assert.ok(Buffer.from(await response.arrayBuffer()).equals(reply));
  console.log(`PASS response: ${reply.length} SSE bytes identical`);
});
