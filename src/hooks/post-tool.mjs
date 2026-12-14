import { scan } from '../scan.mjs';
import { isObject } from '../config.mjs';

export function warning(reason) {
  return { hookSpecificOutput: {
    hookEventName: 'PostToolUse',
    additionalContext: `Privacy: could not redact (${reason}). Treat original output as sensitive; do not repeat it.`,
  } };
}

export function postToolGuard({ tool_response: response }, config, supportsReplacement) {
  if (response == null) throw new Error();
  let found = false;
  function redact(value) {
    if (Array.isArray(value)) return value.map(redact);
    if (isObject(value)) {
      return Object.fromEntries(Object.entries(value).map(([key, child]) => {
        // A structured key/value pair has no assignment operator in either leaf.
        // Check the pair too and keep the original value's type.
        if (typeof child === 'string' && /^(?:[a-z0-9]+[_-]){0,5}(?:api[_-]?)?key$/i.test(key) && child.length >= 16) {
          found = true;
          return [redact(key), '[REDACTED]'];
        }
        return [redact(key), redact(child)];
      }));
    }
    if (typeof value !== 'string') return value;
    const { matches, redacted } = scan(value, config.rules);
    if (matches.length) found = true;
    return redacted;
  }
  const updatedToolOutput = redact(response);
  if (!found) return {};
  if (config.mode === 'advise' || !config.output.redact) return warning('replacement disabled');
  if (!supportsReplacement()) return warning('unsupported or unknown Claude Code version');
  return { hookSpecificOutput: { hookEventName: 'PostToolUse', updatedToolOutput } };
}
