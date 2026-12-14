import { opendirSync } from 'node:fs';
import { join, parse, resolve } from 'node:path';
import { protectedName, protectedNames } from './protected.mjs';

const special = /[?*{}[\]]/;
const quote = c => c.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

// Split alternatives outside classes, never interpolate raw glob text into a
// regex. Bound both expansion and matching work on untrusted tool arguments.
function alternatives(pattern) {
  const pending = [pattern];
  const result = [];
  let budget = 64;
  while (pending.length) {
    if (--budget < 0) throw new Error();
    const value = pending.pop();
    let start = -1;
    let inClass = false;
    let expanded = false;
    for (let i = 0; i < value.length; i++) {
      const c = value[i];
      if (c === '\\') { i++; continue; }
      if (c === '[') inClass = true;
      if (c === ']') inClass = false;
      if (inClass) continue;
      if (c === '{') start = i;
      if (c !== '}') continue;
      if (start === -1) throw new Error();
      const body = value.slice(start + 1, i);
      if (!body.includes(',') || /[\\[\]]/.test(body)) throw new Error();
      for (const part of body.split(',')) pending.push(value.slice(0, start) + part + value.slice(i + 1));
      expanded = true;
      break;
    }
    if (!expanded && start !== -1) throw new Error();
    if (!expanded) result.push(value);
  }
  return result;
}

// Can a glob component start/end with a protected prefix/suffix? A star
// consumes any number of characters; track only positions in the short affix.
function covers(tokens, affix) {
  let positions = new Set([0]);
  for (const token of tokens) {
    const next = new Set();
    for (const pos of positions) {
      if (!token) {
        for (let i = pos; i <= affix.length; i++) next.add(i);
      } else if (token.test(affix[pos])) next.add(pos + 1);
    }
    if (next.has(affix.length)) return true;
    if (!next.size) return false;
    positions = next;
  }
  return false;
}

function segment(pattern) {
  const tokens = [];
  let regex = '';
  let literal = '';
  let dynamic = false;
  let stars = 0;
  for (let i = 0; i < pattern.length; i++) {
    let c = pattern[i];
    if (c === '\\') {
      if (++i === pattern.length) throw new Error();
      c = pattern[i];
    } else if (c === '*') {
      while (pattern[i + 1] === '*') i++;
      if (++stars > 3) throw new Error();
      regex += '[^/]*';
      tokens.push(null);
      dynamic = true;
      continue;
    } else if (c === '?') {
      regex += '[^/]';
      tokens.push(/[^/]/);
      dynamic = true;
      continue;
    } else if (c === '[') {
      const end = pattern.indexOf(']', i + 1);
      if (end === -1) throw new Error();
      const body = pattern.slice(i + 1, end).replace(/^!/, '^');
      if (!body || body === '^' || /[\\[\/]/.test(body)) throw new Error();
      regex += `[${body}]`;
      tokens.push(new RegExp(`[${body}]`, 'i'));
      i = end;
      dynamic = true;
      continue;
    } else if (c === ']' || c === '{' || c === '}') throw new Error();
    regex += quote(c);
    tokens.push(new RegExp(quote(c), 'i'));
    literal += c;
  }
  const prefix = tokens[0] && covers(tokens, '.env.');
  const reversed = tokens.reverse();
  const suffix = ['.pem', '.key', '.p12', '.pfx'].some(ext => covers(reversed, [...ext].reverse()));
  return { literal, dynamic, matches: new RegExp(`^${regex}$`, 'i'), protectedAffix: prefix || suffix };
}

// Never recursively expand ** across a tree. Check protected names at any
// depth, and check concrete matching entries in the resolved directory so
// that a glob naming a junction or hard-link alias gets the same policy.
export function globSensitive(pattern, cwd, sensitive) {
  if (!special.test(pattern) && !pattern.includes('\\')) return false;
  if (!special.test(pattern) && /^[A-Za-z]:[\\/]/.test(pattern) && !pattern.endsWith('\\')) return false;
  if (pattern.length > 1024 || /[!@+?*]\(/.test(pattern)) return true;
  let remaining = 2000;
  function check(value) {
    if (/^[\\/]{2}|^[a-z]:(?![\\/])/i.test(value)) throw new Error();
    const root = parse(value).root;
    const parts = value.slice(root.length).split('/').filter(Boolean);
    let parents = [root || cwd];
    for (const [index, part] of parts.entries()) {
      const last = index === parts.length - 1;
      if (!last && part === '**') continue;
      const { literal, dynamic, matches, protectedAffix } = segment(part);
      if (!dynamic) {
        if (protectedName(literal)) return true;
        parents = parents.map(parent => resolve(parent, literal));
        if (parents.some(sensitive)) return true;
        continue;
      }
      if (protectedAffix || protectedNames.some(name => matches.test(name))) return true;
      const next = [];
      for (const parent of parents) {
        let dir;
        try { dir = opendirSync(parent); }
        catch (error) {
          if (error.code === 'ENOENT' || error.code === 'ENOTDIR') continue;
          throw error;
        }
        try {
          for (let item; (item = dir.readSync());) {
            if (--remaining < 0) throw new Error();
            if (!matches.test(item.name)) continue;
            const candidate = join(parent, item.name);
            if (sensitive(candidate)) return true;
            if (!last && (item.isDirectory() || item.isSymbolicLink())) next.push(candidate);
          }
        } finally { dir.closeSync(); }
      }
      parents = next;
    }
    return false;
  }
  try {
    // A backslash can be a Windows separator or a glob escape. Check both
    // interpretations rather than erasing the escape before compiling it.
    for (const value of new Set([pattern, pattern.replaceAll('\\', '/')])) {
      if (alternatives(value).some(check)) return true;
    }
    return false;
  } catch { return true; }
}
