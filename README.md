# claude-privacy-suite

Zero-dependency Node.js 22+ CLI for Claude Code. It combines three independently useful layers:

1. **Official switches** request less telemetry, error reporting, nonessential traffic and attribution.
2. **Process-scoped network policy** is a manual Mihomo template, not a change to the system firewall.
3. **Request minimization** runs a loopback reverse proxy and synchronous hooks. The proxy removes `metadata.user_id` and verifies the serialized bytes before forwarding. Hooks check prompts, selected tool calls and tool results.

It is **not an anonymity service**. Prompts, code, tool results, authentication and other headers still go to your provider. Trust the upstream and the local machine. DNS, TLS/network metadata, provider logs, data already read or sent, malicious local software and arbitrary shell semantics are outside this threat model.

## Install

Requires Node.js 22 or newer.

```sh
npm install -g claude-privacy-suite
claude-privacy doctor

# or run it without a global install
npx -p claude-privacy-suite claude-privacy doctor
```

The package is published as [`claude-privacy-suite`](https://www.npmjs.com/package/claude-privacy-suite). Installing affects nothing until you run `install --write`; `doctor` and `install --dry-run` only read.

## Try it without changing Claude Code

From this checkout, no install or build step is needed:

```sh
node bin/claude-privacy.mjs doctor
node bin/claude-privacy.mjs install --dry-run
node --test
npm run verify
node scripts/demo.mjs
```

`doctor` checks the runtime, native client on PATH, capabilities and local policy. It does **not** read Claude settings or contact the upstream. `verify` starts and closes two ephemeral loopback listeners. With the native Claude Code CLI installed, these optional checks use temporary settings and synthetic data, not a live provider:

```sh
node scripts/verify-client.mjs
node scripts/verify-client.mjs --hooks
```

See [what was tested](docs/COMPATIBILITY.md) before relying on your client version.

## Configure and run

1. Put the checkout in a **trusted, stable location**. Run `node bin/claude-privacy.mjs init` to create `~/.claude-privacy/config.json` exclusively. Defaults work without this file. No repository-local policy is loaded. See [the defaults](docs/DESIGN.md) and [validation](src/config.mjs).
2. Check `proxy.upstream` before routing anything. It defaults to **`http://127.0.0.1:3425`**, which must already be a trusted compatible gateway. Never put credentials in a URL. Prefer HTTPS for any non-loopback upstream. The proxy is unauthenticated; any local process can reach it. It neither adds credentials nor follows redirects.
3. Start `node bin/claude-privacy.mjs proxy` and keep it running. The default listener is `127.0.0.1:3426`. Stop with Ctrl+C. Restart after editing proxy policy. If you change the port, reinstall the env setting too.
4. Preview your intended settings file, then opt in to writing. For a separate file:

```sh
node bin/claude-privacy.mjs install --settings ./privacy-settings.json --dry-run
node bin/claude-privacy.mjs install --settings ./privacy-settings.json --write
claude --settings ./privacy-settings.json
```

`install` never writes without `--write`. Without `--settings`, preview just lists the changes; **`install --write` targets `~/.claude/settings.json`**. Existing settings must be valid JSON. Managed env keys (including `ANTHROPIC_BASE_URL`) are replaced, unrelated values and hooks retained. The installer uses the current absolute Node and CLI paths, not a shell. Do not move them after installation. An identical install is a no-op. Existing files get a sibling `.<uuid>.bak` before a staged JSON validation and rename. Backups may contain secrets: keep them private and outside version control. Avoid concurrent edits. To roll back, inspect the backup, restore it over the target when no later changes would be lost, or remove just the added hook groups and restore the previous env values. For a new separate file, stop passing `--settings`. Restart Claude Code.

The [settings](templates/settings.snippet.json) and [hook](templates/hooks.snippet.json) snippets can also be reviewed manually. Replace the absolute script placeholders before using the latter. Turning off nonessential traffic can disable automatic updates, feedback and features such as Remote Control; maintain updates separately. Check for overriding settings or disabled hooks in your environment.

## Policy and limits

- `mode: "advise"` warns instead of blocking or replacing on matches. Hook errors still deny prompts and guarded calls; post-tool errors warn. Proxy enforcement is independent.
- Built-in IDs cover AWS access key IDs, GitHub PATs, PEM private keys, Bearer/JWT, Slack and long quoted key assignments. Patterns can miss secrets and flag examples. `rules.pii` enables email, mainland China mobile and citizen ID **formats**, not identity validation. `prompt.secrets` and `prompt.pii` each take `block` or `warn`. `rules.extra` is reserved and must be empty.
- `tools.sensitivePaths` is `ask` or `deny`. `ask` becomes `deny` outside recognized interactive CLI runs. Lexical checks also use `realpathSync.native` on targets and `~/`, environment-variable and `allowPaths` entries; missing paths resolve their nearest existing ancestor. Windows drive-relative, device/network, unresolved-path and path-resolution failures are conservatively blocked. This reduces symlink/junction aliases but does not eliminate filesystem races, broad recursive searches or Bash expansion. `allowPaths` accepts exact paths, not globs. `tools.denyCommands` contains executable names. Only `Read`, `Grep` and `Bash` have preflight guards, **not WebFetch, PowerShell or MCP arguments**. A Read ordinary-file scan checks only the first 256 KiB and denies a secret there; later offsets still need replacement and the outbound proxy.
- Output replacement is conditional, never a protection guarantee on its own. `output.redact: false`, an unknown/old client or scan errors produce a warning without a replacement. The tool already ran; other hooks, transcripts and telemetry can see the original. See [fallback semantics](docs/COMPATIBILITY.md). Hook input above 32 MiB is an error, never silently truncated. Reasons contain rule IDs, never matched values.
- The proxy handles HTTP(S) upstreams, not TLS interception. It buffers requests up to `proxy.maxBodyBytes` (at most 32 MiB); overflow returns 413. It expects uncompressed UTF-8 JSON on `/v1/messages` and subpaths, including token counting and batch `requests[].params`. Malformed or unverifiable metadata returns 502. **`proxy.failClosed: false` permits sending the original body on those errors.** By default `proxy.scanSecrets` scans the final raw text and any valid JSON-decoded content on every route, returning empty 502 on a hit. Setting it false disables this last boundary; `failClosed` does not override the scan. This can reject synthetic examples or authorized secret transfer, and does not detect every secret. `stripHeaders` applies to all requests, `stripMetadata` must include `user_id`. Neither removes arbitrary text from prompts. Response bodies stream without decompression or SSE parsing. Logs use known route labels only; unknown paths and query values are not logged.
- Review [Mihomo rules](templates/mihomo-rules.yaml) manually. `REJECT` also blocks direct API, sign-in and web traffic for `claude.exe`; an independent, trusted gateway is required. Adapt the binary name on other platforms without removing the process condition. Nothing here installs, edits or verifies a network policy.

- Grep `glob`/`path` and Bash path tokens use the same conservative matcher (`*`, `?`, `**`, character classes, brace alternatives and backslash escapes). It checks protected names and resolved matches. Invalid or over-budget patterns take the sensitive-path policy. This is not full shell expansion or an exhaustive recursive search.
- For multi-link files the guard also compares filesystem identities (`dev:ino`) against known protected names under the event cwd, the target parent and home, with a bounded directory index (2,000 entries, depth 4). Identity lookup is three-state: `sensitive`, `not-sensitive` or `unknown`. Budget, depth, permission or stat failures make an unhit target `unknown`, so the guard denies in enforce mode or asks interactively instead of silently allowing; only complete indexes are cached, and an allowlist cannot override an unknown identity. Large or unreadable protected roots can therefore conservatively deny ordinary multi-link files by design. Ordinary files remain allowed when a complete index confirms no protected identity. Hard links outside known roots, races and unrecognized names remain limits. The outbound scan recognizes only built-in high-confidence patterns, **not arbitrary custom credentials**. Do not assume it will catch a missed path.

## License and review

[MIT](LICENSE). See [design and license boundaries](docs/DESIGN.md) and [upstream review checklist](templates/UPSTREAM-AUDIT.md). The implementation, rules and tests are original; no external rule corpus or GPL code is included.
