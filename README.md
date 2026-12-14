# claude-privacy-suite

Privacy hardening for Claude Code, assembled from three layers that can each be verified:

1. **Official switches** — telemetry, error reporting, nonessential traffic and attribution headers off.
2. **Network scope** — process-scoped rules that stop `claude.exe` from reaching Anthropic telemetry/feature-flag domains without touching other apps.
3. **Request minimization** — a local proxy that removes identity metadata from model requests and refuses to forward when verification fails, plus Claude Code hooks that block secrets in prompts and redact them from tool output.

Status: v0.1 in development. See `docs/DESIGN.md`.

## Non-goals

Prompts, code and tool results still go to your model provider. This project does not hide the network path, DNS, TLS metadata or server-side logs, and it cannot protect data that another process already read.

## License

MIT. See `LICENSE`. Upstream projects that informed the design are credited in `docs/DESIGN.md`; no GPL-3.0 code is used.
