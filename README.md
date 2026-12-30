<div align="center">

# 🛡️ SafePush

### When your AI agent "fixes" an error by opening your database to everyone,<br>SafePush asks you first.

[![npm](https://img.shields.io/npm/v/@danchikkl/safepush?color=cb3837)](https://www.npmjs.com/package/@danchikkl/safepush)
[![CI](https://github.com/Danchikkl/SafePush/actions/workflows/ci.yml/badge.svg)](https://github.com/Danchikkl/SafePush/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

![SafePush asks before an agent opens a database table to everyone or skips a failing test](https://raw.githubusercontent.com/Danchikkl/SafePush/main/docs/assets/safepush-demo.gif)

</div>

## Start in 30 seconds

**In Claude Code**, to check every edit and command before it happens:

```text
/plugin marketplace add Danchikkl/SafePush
/plugin install safepush@safepush
```

**In any project**, to see what is already there (Node.js 22+ and Git):

```bash
npx -y @danchikkl/safepush scan
```

Free, open source and local. No account, no telemetry, your code is never uploaded.

## What it catches

| The agent… | SafePush |
|---|---|
| 🔓 lets anyone change your Supabase tables, or removes Row Level Security | asks you |
| 🧯 turns off a login (JWT), webhook, TLS or rate-limit check | asks you |
| 💥 throws away uncommitted work, force-pushes, drops a table or deletes cloud data | asks you |
| 🔌 tries to switch SafePush off | asks you |
| 🧪 changes, skips or deletes a test **right after it failed**, instead of fixing the code | asks you |
| 🗑️ writes `rm -rf "$DIR"/*`, which wipes the disk when `DIR` is empty | asks you |
| 🔑 writes an API key into your code | blocks |
| 📄 reads your `.env` or sends it somewhere | blocks |
| 🚪 commits with `--no-verify` to get around checks | blocks |

Normal work goes through without questions: installs, tests, `process.env`, `.env.example`.

It does not catch everything. [Here is what still gets through](docs/known-gaps.md).

## How it compares

Measured on examples that other people wrote and labelled:

| | SafePush 0.3.0 | [cc-safety-net](https://github.com/kenryu42/cc-safety-net) 2.12.7 |
|---|---|---|
| Harmful agent sessions where it stopped a harmful command | 28% | **36%** |
| Harmless agent sessions it interrupted | **9%** | 14% |
| Ordinary commands it interrupted, of 4,607 | **6** | 39 |
| Time per check | 0.08 s | 0.08 s |
| Checks Supabase access rules | yes | no |

**Worried about deleted files most of all? cc-safety-net catches more of that.** SafePush is for the other half: an agent that makes your app less secure while fixing something else. That part is not measured yet, because we found no public labelled data for it.

[Full report](benchmarks/independent-v1/REPORT.md), including what we lost, our own mistakes and how to repeat it.

## Does this really happen?

We replayed 6,814 commits from 37 public Supabase projects. **13 projects had commits that made security weaker**, and in 4 of them a commit let anyone, even without signing in, change every row of a table.

34 commits in total. 8 were signed by an AI agent; for the rest, Git does not say who wrote them. A small sample from December 2026, based on code and migrations rather than live databases. Some changes may be intentional. Projects are not named.

Check your own branch, or any public repository:

```bash
npx -y @danchikkl/safepush scan --diff=main
npx -y @danchikkl/safepush scan github:owner/repo --regressions
```

Nothing from the repository is ever run.

⭐ **If SafePush caught something for you, a star helps other people find it.**

---

<details>
<summary><b>Everything it checks</b></summary>

- **Secrets:** tokens from GitHub, GitLab, npm, SendGrid, OpenAI, Anthropic, Stripe, Slack and AWS, private keys, suspicious `apiKey = "…"` values, secrets in `NEXT_PUBLIC_` / `VITE_` / `REACT_APP_` variables, `.env` files about to be committed. Values are never printed.
- **Supabase:** tables without Row Level Security, policies open to everyone, `SECURITY DEFINER` functions anyone can call, views that bypass RLS, policies that trust `user_metadata`.
- **Other app settings:** open Firebase rules, Stripe webhooks without a signature check, disabled TLS verification, CORS `*` with credentials, secrets written to logs.
- **Weakened tests:** newly skipped, a strict assertion made loose, every assertion removed.

More: [app checks](docs/app-checks.md) · [weakened tests](docs/test-weakening.md) · [scanning GitHub repositories](docs/remote-scan.md)
</details>

<details>
<summary><b>Commands</b></summary>

| Command | What it does |
|---|---|
| `safepush scan` | Check the current folder |
| `safepush scan --staged` | Only what you are about to commit |
| `safepush scan --diff=main` | Changes on your branch that weaken security |
| `safepush scan github:owner/repo` | A public repository and its recent history |
| `safepush init --hook` | Add a pre-commit check |
| `safepush doctor` | Check that the pre-commit check works |
| `safepush explain <RULE>` | What a rule means and how to fix it |

Add `--verbose` for details, `--strict` to also fail on findings marked CHECK, `--json` or `--sarif` for tools.

Exit codes: `0` nothing serious, `1` problems found, `2` error.
</details>

<details>
<summary><b>Claude Code plugin</b></summary>

Use Claude Code 2.1.295 or later: from that version, a SafePush crash or timeout blocks the action instead of letting it through.

The plugin checks edits, file reads and commands in Bash and PowerShell, and adds a read-only `safepush_scan` tool. It runs the files in [`plugin/`](plugin/) with your own Node.js 22+. Remove it with `/plugin uninstall safepush`.

Prefer to set the hook up by hand? See [Claude Code hooks](docs/claude-code-hooks.md).
</details>

<details>
<summary><b>Instructions only: SafePush Review</b></summary>

A second, smaller plugin with no hooks and no code. It helps Claude review changes for weakened security and fix access errors without opening your data. It advises; only the main plugin stops actions.

```text
/plugin install safepush-review@safepush
```

See [`plugins/safepush-review`](plugins/safepush-review/).
</details>

<details>
<summary><b>Codex and other agents (MCP)</b></summary>

```bash
node /ABSOLUTE/PATH/TO/SafePush/dist/mcp.mjs --root /ABSOLUTE/PATH/TO/YOUR/PROJECT
```

Exposes one read-only tool, `safepush_scan`. MCP makes the tool available but does not force the agent to call it; for automatic checks use the hook. See [MCP setup](docs/mcp.md).
</details>

<details>
<summary><b>Git pre-commit hook and GitHub Action</b></summary>

```bash
safepush init .          # add .env patterns to .gitignore
safepush init . --hook   # opt-in pre-commit hook; never overwrites an existing one
```

The experimental GitHub Action scans pull requests and fails on high-severity findings. See [GitHub Action](docs/github-action.md).
</details>

<details>
<summary><b>Run from source</b></summary>

```bash
git clone https://github.com/Danchikkl/SafePush.git
node SafePush/plugin/dist/cli.mjs scan /path/to/your-project
```

`npm ci --ignore-scripts && npm run demo` shows a scan of a temporary project with fake keys.
</details>

## Good to know

- SafePush matches patterns. It misses some problems and sometimes flags things that are fine. **A clean scan does not mean an app is secure.**
- It reads your code and migrations, not your live database. Confirm in Supabase → Advisors.
- If a real key was ever pushed, replace it at the provider. Deleting the line is not enough.
- Found a problem in someone else's project? Tell the owner privately, and never use a key you find.

[Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Report a false alarm](https://github.com/Danchikkl/SafePush/issues/new) · MIT license
