# v0.1 local verification

## Traversal-budget fail-closed repair (targeted, not an independent approval)

On baseline `41ce15b`, the unmodified reviewer `traversal-cap-client.mjs` probe reproduced the leak with temporary settings and a loopback Messages service: `capBypassAliasFound=true`, `directProtectedPathSensitive=true`, `aliasSensitive=false`, `sameDev=true`, `sameIno=true`, `denialObserved=false`, `rawSyntheticTokenReachedUpstream=true`, `messages=2`. The new regression also failed before implementation with `false !== 'unknown'`.

The repaired identity query returns `sensitive`, `not-sensitive` or `unknown`. Incomplete traversal cannot certify a miss, does not populate the cache, emits one generic warning per degraded collection, and produces deny/ask rather than allow. The original probe file was not edited. Its in-memory repaired run selected directory entry 2001 deterministically, required alias sensitivity and denial, and moved the ordinary hard-link assertion to a separate complete-index home. It reported:

```json
{"messages":2,"capBudgetAliasSelected":true,"directProtectedPathSensitive":true,"aliasSensitive":true,"sameDev":true,"sameIno":true,"ordinaryFilesInCompleteIndexAllowed":true,"denialObserved":true,"rawSyntheticTokenReachedUpstream":false,"clientAndProxyOutputRedacted":true}
```

The focused suite is 7/7. Its budget case checks `unknown`, default deny, interactive ask, allowlist non-override, one warning for the first degraded query, and discovery of the same alias after the root shrinks below the budget (proving the incomplete result was not reused). Existing glob and ordinary hard-link cases remain. Final checkout checks exited 0:

```text
$ node --test
Node 24.19.0: tests 45 / pass 45 / fail 0 / skipped 0
$ npm run verify
PASS upstream: metadata.user_id, empty metadata and configured header absent
PASS response: 49 SSE bytes identical
$ node bin/claude-privacy.mjs doctor
OK Node v24.19.0
OK Claude Code 2.1.346
OK updatedToolOutput available
OK exec hooks and onFailure supported
OK outbound secret scan
INFO offline checks only; settings, routing and upstream reachability not inspected
```

Large or unreadable protected roots now intentionally reject some ordinary multi-link files when identity coverage is unknown. This is targeted evidence only, not a claim of independent review approval.

## Targeted checks after round 2 (not an independent approval)

Windows 11, Claude Code 2.1.346, temporary settings and loopback only. On `e89dd52`, the original `grep-glob-client.mjs` and `hardlink-client.mjs` reviewer probes each reported two Messages requests, `directProtectedPathSensitive=true`, `globSensitive=false` or `aliasSensitive=false`, and `rawSyntheticTokenReachedUpstream=true`. Both path-policy failures were reproduced. All five initial tests in `test/path-aliases.test.mjs` failed on that baseline. A sixth test for the traversal depth limit was added after implementation.

For the repaired run the external probe files were left intact. Their in-memory copies replaced the old hardcoded `false` assertion and output field with the actual matcher decision, required the denial reason on the receiving end, and asserted two Messages, no synthetic value and no disclosure in client/proxy logs. No credential or request content is recorded here.

| Local client probe | Sensitive | Denial observed | Synthetic value reached upstream | Messages |
| --- | --- | --- | --- | ---: |
| Grep `[.]npmrc` | true | true | false | 2 |
| Read `note.txt` linked to `.npmrc` | true | true | false | 2 |

Reproducible checkout checks (exit 0):

```text
$ node --test --test-reporter=spec test/path-aliases.test.mjs
tests 6 / pass 6 / fail 0 / skipped 0
$ node --test
Node 22.22.2: tests 44 / pass 44 / fail 0 / skipped 0
Node 24.19.0: tests 44 / pass 44 / fail 0 / skipped 0
$ npm run verify
PASS upstream: metadata.user_id, empty metadata and configured header absent
PASS response: 49 SSE bytes identical
$ node bin/claude-privacy.mjs doctor
OK Node v24.19.0
OK Claude Code 2.1.346
OK updatedToolOutput available
OK exec hooks and onFailure supported
OK config: defaults; mode=enforce; pii=false
OK loopback listen 127.0.0.1:3426; upstream URL validated (http:)
OK proxy policy: verify metadata.user_id; 2 header rules
OK failClosed
OK outbound secret scan
INFO offline checks only; settings, routing and upstream reachability not inspected
```

See [path policy limits](COMPATIBILITY.md#path-policy-limits). No new scan exceptions were added; the disclosed false-positive tradeoff remains. These are targeted checks, not a third review or evidence for other platforms.

## Review-round-1 repairs

The independent review on `9a97572` confirmed two majors: a no-PATH client capability fallback could send an original Read result, and a junction alias could bypass a sensitive path. This repair adds canonical path checks, a 256 KiB ordinary-file Read prefix guard and a default outbound secret scan. It does not change real Claude settings or publish anything.

`test/privacy-boundaries.test.mjs` has six boundary cases; all six failed before the implementation changes. With the completed fix, both runtimes exited 0:

```text
$ node --test                         # Node 24.19.0
tests 38
pass 38
fail 0
cancelled 0
skipped 0
$ node --test                         # Node 22.22.2
tests 38
pass 38
fail 0
cancelled 0
skipped 0
```

The exact real-client commands were also rerun with local Messages responses and temporary settings:

```text
$ node scripts/verify-client.mjs --fallback
PASS UserPromptSubmit: blocked without echo or upstream Messages
PASS no Claude on hook PATH: proxy 502 reject-secret; one clean inference upstream, no secret forwarded
$ node scripts/verify-client.mjs --hooks
PASS UserPromptSubmit: blocked without echo or upstream Messages
PASS claude -p: LOOPBACK_OK (local Messages; no metadata.user_id)
PASS Read result: replacement observed on the next Messages request
PASS PreToolUse: secret in ordinary file denied before Read
PASS PreToolUse: sensitive Read denied in print mode
$ node scripts/verify-client.mjs
PASS claude -p: LOOPBACK_OK (local Messages; no metadata.user_id)
$ npm run verify
PASS upstream: metadata.user_id, empty metadata and configured header absent
PASS response: 49 SSE bytes identical
$ node bin/claude-privacy.mjs doctor
OK Node v24.19.0
OK Claude Code 2.1.346
OK updatedToolOutput available
OK exec hooks and onFailure supported
OK config: defaults; mode=enforce; pii=false
OK loopback listen 127.0.0.1:3426; upstream URL validated (http:)
OK proxy policy: verify metadata.user_id; 2 header rules
OK failClosed
OK outbound secret scan
INFO offline checks only; settings, routing and upstream reachability not inspected
```

The Windows boundary test creates a temporary junction targeting `.ssh/config`. Its Read, missing descendant and environment-expanded paths deny; `C:.env` also denies. The same test exercises a canonical allowlist. The fallback test launches the client by absolute path but sets hook PATH to a directory without `claude.exe`. A synthetic secret is beyond the Read prefix window; the subsequent request reaches the proxy, which logs `reject-secret`, 502 and zero sent bytes. The receiving Messages endpoint got one clean inference only. The separate `--hooks` run places the same file beyond that window, verifies the replacement on the next request, then verifies prefix and path denial. No raw request text is logged.

Before repair, the no-PATH probe observed `raw=true, replaced=false, warning=true`: a warning may be delivered and still does not protect the original result. The official note-dropping sentence specifically describes `classifierContext`, not `additionalContext`. See [compatibility](COMPATIBILITY.md) for the corrected distinction. These tests do not establish universal rule coverage, race freedom, interactive behavior, another OS or a live upstream.

## Initial v0.1 verification

The following earlier baseline remains relevant to the unaffected checks; the current test total is 38.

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
