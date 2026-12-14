import { readFileSync } from 'node:fs';

function loadRules() {
  const builtin = JSON.parse(readFileSync(new URL('./rules/builtin.json', import.meta.url), 'utf8'));
  return builtin.map(({ id, kind, pattern, ignoreCase }) => ({
    id, kind, regex: new RegExp(pattern, ignoreCase ? 'gi' : 'g'),
  }));
}

let rules;

// Early exit without collecting matches or building a second copy of a large body.
export function hasSecret(text) {
  rules ??= loadRules();
  for (const { kind, regex } of rules) {
    if (kind !== 'secret') continue;
    regex.lastIndex = 0;
    const found = regex.test(text);
    regex.lastIndex = 0;
    if (found) return true;
  }
  return false;
}

export function isSecretField(key, value) {
  return typeof value === 'string' && value.length >= 16 && /^(?:[a-z0-9]+[_-]){0,5}(?:api[_-]?)?key$/i.test(key);
}

export function scan(text, { pii = false } = {}) {
  // Rule load/compile errors must reach the hook's fail-closed error handler.
  rules ??= loadRules();
  const matches = [];
  for (const { id, kind, regex } of rules) {
    if (kind === 'pii' && !pii) continue;
    for (const hit of text.matchAll(regex)) {
      matches.push({ id, kind, start: hit.index, end: hit.index + hit[0].length });
    }
  }
  // Merge overlapping spans, e.g. a PAT inside a quoted assignment. Replacing
  // one rule at a time could leave the tail of a longer match visible.
  matches.sort((a, b) => a.start - b.start);
  let end = 0;
  const parts = [];
  for (const hit of matches) {
    if (hit.start >= end) parts.push(text.slice(end, hit.start), '[REDACTED]');
    end = Math.max(end, hit.end);
  }
  parts.push(text.slice(end));
  return { matches, redacted: parts.join('') };
}
