# Unverified runner fields (Claude Code)

Confirm each against current Claude Code docs before the first unattended run. Change status to `confirmed` or `fixed: <how>`.

- Claude Code: `tool_response` key in PostToolUse payload — trace.py tolerates absence; dry run with simulated payload only
- Claude Code: `$CLAUDE_PROJECT_DIR` expansion in hook `command` — confirmed (live run 2026-12-05 wrote traces and status.json)
- Claude Code: `permissions.ask` key — generated; not exercised headless (`claude -p` treats ask as deny unless a permission prompt tool is set)
- Claude Code: rule syntax `Edit(crates/**)` relative-path anchoring — UNVERIFIED (patterns may need a leading `/` to anchor to the project root)
- Claude Code: OS-level network sandboxing — not provided; `Bash(cargo …)` can reach the network (crates.io) by design
