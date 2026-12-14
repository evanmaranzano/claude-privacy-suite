import test from 'node:test';
import assert from 'node:assert/strict';
import { scan } from '../src/scan.mjs';

const fake = 'A'.repeat(36);
const positives = {
  'aws-access-key': 'AKIA' + fake.slice(0, 16),
  'github-pat': 'ghp_' + fake,
  'pem-private-key': ['BEGIN', 'END'].map(part => `-----${part} EC PRIVATE KEY-----`).join('\nnot-key-material\n'),
  'bearer-token': 'BEARER ' + fake,
  jwt: ['eyJ' + fake, 'eyJ' + fake, fake].join('.'),
  'slack-token': 'xoxb-' + fake,
  'key-assignment': `api_key = "${fake}"`,
};

for (const [id, sample] of Object.entries(positives)) {
  test(`builtin ${id} returns positions only and removes every instance`, () => {
    const result = scan(`a ${sample} b ${sample} c`);
    assert.equal(result.redacted, 'a [REDACTED] b [REDACTED] c');
    assert.equal(result.matches.length, 2);
    assert.deepEqual(result.matches[0], { id, kind: 'secret', start: 2, end: 2 + sample.length });
    assert.ok(!JSON.stringify(result).includes(sample));
  });
}

test('PII off by default; email, mainland mobile and citizen ID patterns separately identified', () => {
  const input = ['person@example.invalid', '139' + '0'.repeat(8), '110000' + '19900101' + '000X'].join(' ');
  assert.equal(scan(input).redacted, input);
  const { matches, redacted } = scan(input, { pii: true });
  assert.deepEqual(matches.map(m => m.id), ['pii-email', 'pii-phone', 'pii-id']);
  assert.equal(redacted, '[REDACTED] [REDACTED] [REDACTED]');
});

test('does not flag names, short examples, public keys, unquoted assignments or partial identifiers', () => {
  for (const text of ['AKIA', 'ghp_short', 'xoxb-test', 'Bearer token', 'key="short"',
    `key = ${fake}`, '-----BEGIN PUBLIC KEY-----', 'a' + positives['aws-access-key']]) {
    assert.deepEqual(scan(text), { matches: [], redacted: text });
  }
});

test('overlaps redact the union; long text is not truncated', () => {
  const prefix = 'x'.repeat(1024 * 1024) + '\n';
  const { matches, redacted } = scan(prefix + `key="${positives['github-pat']}"`);
  assert.equal(matches.length, 2);
  assert.ok(redacted === prefix + '[REDACTED]');
});
