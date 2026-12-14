# Upstream privacy review

Record the URL, immutable revision, license, reviewer, date and tested client/platform. Report **observed**, **inferred** and **not tested** separately. Use synthetic inputs and retain only redacted evidence. A passing scan alone is not proof of delivery protection.

| Question | Evidence to collect | Result / gaps |
| --- | --- | --- |
| What can be reused? | License of the code, data, regexes, fixtures and transitive sources; attribution and distribution requirements | |
| What runs or changes during installation? | Review scripts/downloads, destination and version checks, dry run, backup, refusal to clobber, atomic replacement, syntax check and rollback | |
| Which code handles the real request? | Reproduce on the target client. Compare each claimed field against a capture at a local receiving endpoint, not against edits to a file | |
| Can it fail open? | Inject invalid JSON, transform/verifier exceptions, truncated input and oversized bodies; count requests at the receiver. Check that streams and auth still work | |
| Who can change the policy? | Inspect trust boundaries for repo config, cwd, plugin hooks, command resolution, inherited environment and permissions | |
| What gets inspected? | Test prompts, file paths, Bash, Grep, WebFetch, MCP arguments, nested tool results, multiline text and tail matches. List exclusions | |
| What happens on a hit or a hook failure? | Test interactive and headless modes, timeout, missing executable, invalid output, scanner error and unknown client version. Verify actual replacement on the next request; warnings are not redaction | |
| Could diagnostics leak data? | Check both streams, reasons, logs, traces, transcripts, backups, query strings and headers using synthetic sentinels | |

Verdict: ___ · blockers: ___ · accepted limitations: ___ · rerun commands and sanitized results: ___
