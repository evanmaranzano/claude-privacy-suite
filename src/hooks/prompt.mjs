import { scan } from '../scan.mjs';

export function block(reason) {
  return { decision: 'block', reason,
    hookSpecificOutput: { hookEventName: 'UserPromptSubmit', suppressOriginalPrompt: true } };
}

export function promptGuard({ prompt }, config) {
  if (typeof prompt !== 'string') throw new Error();
  const { matches } = scan(prompt, config.rules);
  if (!matches.length) return {};
  const reason = `Privacy: ${[...new Set(matches.map(hit => hit.id))].join(', ')}`;
  if (config.mode === 'enforce' && matches.some(hit =>
    config.prompt[hit.kind === 'secret' ? 'secrets' : 'pii'] === 'block')) return block(reason);
  return { systemMessage: reason };
}
