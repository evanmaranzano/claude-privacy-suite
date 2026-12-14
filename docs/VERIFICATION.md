# v0.1 local verification

2026-12-14 · Windows 11 · native Claude Code · loopback only. Commands below ran from the repository root. No live provider, account credentials, user settings or network policy changes were needed. Each listed run exited 0. Timings and npm's banner are omitted.

## Deliverables

- CLI/package: `package.json`, `bin/claude-privacy.mjs`. The existing MIT `LICENSE` is unchanged.
- Runtime: `src/client.mjs`, `src/config.mjs`, `src/install.mjs`, `src/proxy.mjs`, `src/scan.mjs`, `src/rules/builtin.json`, `src/hooks/{prompt,pre-tool,post-tool}.mjs`.
- Manual review/installation: `templates/{settings.snippet.json,hooks.snippet.json,mihomo-rules.yaml,UPSTREAM-AUDIT.md}`.
- Verification: `scripts/{loopback,verify,verify-client,demo}.mjs`, `test-support/sandbox.mjs`, `test/{config,hooks,proxy,scan}.test.mjs`.
- Updated `README.md` and `docs/DESIGN.md`; added [compatibility notes](COMPATIBILITY.md) and this report.

## Runtime and unit tests

```text
$ claude --version
2.1.346 (Claude Code)
$ node bin/claude-privacy.mjs doctor
OK Node v24.19.0
OK Claude Code 2.1.346
OK updatedToolOutput available
OK exec hooks and onFailure supported
OK config: defaults; mode=enforce; pii=false
OK loopback listen 127.0.0.1:3426; upstream URL validated (http:)
OK proxy policy: verify metadata.user_id; 2 header rules
OK failClosed
INFO offline checks only; settings, routing and upstream reachability not inspected
```

`node --test` summary with each Node version selected (no preload or environment proxy):

| Node | Tests | Pass | Fail | Cancelled | Skipped |
| --- | ---: | ---: | ---: | ---: | ---: |
| v22.22.2 | 31 | 31 | 0 | 0 | 0 |
| v24.19.0 | 31 | 31 | 0 | 0 | 0 |

Includes scanner overlap and long-tail inputs, isolated configuration and install/backup, malformed stdin, path and command policy, fallback schema, SSE first chunk before completion, fixed-length and chunked overflow, upstream disconnect, and an injected serializer that reintroduces `user_id`. The last case must return 502 with no upstream request. During development the Grep `.env*` case initially returned no decision; the path matcher was fixed and the test retained.

## Synthetic request and direct hook demos

```text
$ npm run verify
> node scripts/verify.mjs
PASS upstream: metadata.user_id, empty metadata and configured header absent
PASS response: 49 SSE bytes identical
$ node scripts/demo.mjs
{"decision":"block","reason":"Privacy: aws-access-key","hookSpecificOutput":{"hookEventName":"UserPromptSubmit","suppressOriginalPrompt":true}}
{"hookSpecificOutput":{"hookEventName":"PostToolUse","updatedToolOutput":{"stdout":"[REDACTED]","stderr":"","interrupted":false,"isImage":false}}}
```

An additional manual HTTPS loopback check used an in-memory ephemeral certificate (OpenSSL 3.5.7) and a process-local trust anchor under Node 24; no system trust changes or TLS verification bypass. It returned `PASS HTTPS upstream: trusted ephemeral certificate, path prefix, query and metadata`. This manual check is not part of the Node-only test suite.

## Real client, local Messages responses

```text
$ node scripts/verify-client.mjs
PASS claude -p: LOOPBACK_OK (local Messages; no metadata.user_id)
$ node scripts/verify-client.mjs --hooks
PASS UserPromptSubmit: blocked without echo or upstream Messages
PASS claude -p: LOOPBACK_OK (local Messages; no metadata.user_id)
PASS Read result: replacement observed on the next Messages request
PASS PreToolUse: sensitive Read denied in print mode
```

These are the exact reproducible commands. The script supplies the ephemeral `--settings` path, port, isolated home and client arguments at runtime; it also sets the loopback URL in the child environment so a missed settings override cannot select a live model provider. The server generates the text, not a paid model. Neither prompts nor request bodies are logged. `node scripts/verify.mjs` and the `--hooks` check also passed under Node 22.22.2.

**Not verified:** live upstream authentication, interactive terminal behavior, real network blocking, full telemetry suppression, other clients or other operating systems. The eight Windows process/domain rules were checked as text only. See [client contract and caveats](COMPATIBILITY.md) for the distinction between standalone decisions and observed model-bound output.
