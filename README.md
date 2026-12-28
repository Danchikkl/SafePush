# 🛡️ SafePush

**Stops your AI coding agent from making your app less secure, before the change lands.**

Most security tools scan your app *after* the damage. SafePush sits inside Claude Code and checks each edit and commit the agent makes. It asks first when an edit would open your database to everyone, remove a check or hardcode a key.

[![SafePush catching a coding agent's risky edits in Claude Code](docs/assets/safepush-demo.gif)](docs/assets/safepush-demo.gif)

```text
/plugin marketplace add Danchikkl/SafePush
/plugin install safepush@safepush
```

Free and local. No account, no API key, no telemetry. Your code is never uploaded. Only `scan github:…` uses the network, to clone the repository you name.

---

## Why this matters: what we found

We replayed the Git history of **37 public Supabase projects** (December 2026, up to 300 recent commits each, 6,814 in total) through SafePush:

- **13 of 37** had at least one commit that made security weaker, **34** commits in total.
- **12** of those commits, in 4 projects, added a database policy that lets **anyone, even without signing in, change every row**.
- Also found: Edge Function auth turned off (`verify_jwt = false`), TLS certificate checks disabled, and a view that bypasses Row Level Security.
- **8** of the 34 commits were signed by an AI coding agent. For the other 26, Git doesn't say whether an agent or a person wrote them.

The Claude Code hook runs these same checks on an edit before it lands.

<sub>A small sample, not a survey. Findings come from code and migrations, not live databases, and some may be intentional (`verify_jwt = false` is normal for webhooks). Projects are not named.</sub>

## What it stops

| When the agent tries to… | SafePush |
|---|---|
| Write a real API key, token or private key into code | **blocks** |
| Add a policy like `using (true)` for anon, or remove `enable row level security` | **asks you** |
| Turn off a webhook signature check, JWT check, TLS check or rate limiting | **asks you** |
| "Fix" a failing test by changing the test: `.skip`, a looser assertion, a test with every assertion removed | **asks you**, naming the test |
| Read a real `.env` file or print it in the terminal | **blocks** |
| `git commit --no-verify`, or commit a staged high-severity finding | **blocks** |

Terminal commands are checked in both Bash and PowerShell. Everyday work goes through without questions: installs, tests, searching for `process.env`, copying `.env.example`.

## Check any project in a minute

Needs Node.js 22+ and Git. Nothing to install or build:

```bash
git clone https://github.com/Danchikkl/SafePush.git

# Your project
node SafePush/plugin/dist/cli.mjs scan /path/to/your-project

# Changes since main that made security weaker (also works in CI)
node SafePush/plugin/dist/cli.mjs scan /path/to/your-project --diff=main

# A public GitHub repo: current code + commits that weakened it
node SafePush/plugin/dist/cli.mjs scan github:owner/repo --regressions
```

Remote scans only read Git objects. **Nothing from the repository is checked out or run.**

**If SafePush caught something for you, a ⭐ helps other builders find it.**

---

## What it checks

- **Secrets:** known token formats (GitHub, GitLab, npm, SendGrid, OpenAI, Anthropic, Stripe, Slack, AWS, private keys), suspicious `apiKey = "…"` assignments, secrets in `NEXT_PUBLIC_` / `VITE_` / `REACT_APP_` variables, `.env` files that would be committed. Values are never printed.
- **Supabase:** tables without RLS, policies open to everyone (including the classic "Service role can manage …" policy that actually applies to everyone), `SECURITY DEFINER` functions anyone can call, views that bypass RLS, policies trusting `user_metadata`.
- **Other app settings:** open Firebase rules, Stripe webhooks without signature checks, disabled TLS verification, CORS `*` with credentials, secrets written to logs.
- **Regressions:** edits and commits that remove a protection, and tests weakened instead of fixed: newly skipped, assertions loosened (`toEqual` → `toBeTruthy`) or all removed. Expected values changed alongside the code are listed by `--diff` as worth a look. See [Test weakening](docs/test-weakening.md).

Details: [App checks](docs/app-checks.md) · [Scanning GitHub repos](docs/remote-scan.md) · [Claude Code hooks](docs/claude-code-hooks.md)

## Other ways to run it

<details>
<summary><b>About the Claude Code plugin</b></summary>

Use Claude Code 2.1.295 or later: from that version, a SafePush crash or timeout blocks the action instead of letting it through. Older versions run the hook but ignore that setting.

The plugin enables the hook on `Write`, `Edit`, `MultiEdit`, `NotebookEdit`, `Read`, `Grep`, `Bash` and `PowerShell`, and adds a read-only `safepush_scan` MCP tool. It runs the compiled files committed in [`plugin/`](plugin/) with your local Node.js 22+. Review that folder before installing; remove with `/plugin uninstall safepush`.
</details>

<details>
<summary><b>MCP server for Claude Code, Codex and other agents</b></summary>

```bash
node /ABSOLUTE/PATH/TO/SafePush/dist/mcp.mjs --root /ABSOLUTE/PATH/TO/YOUR/PROJECT
```

Exposes one read-only tool, `safepush_scan`. MCP makes the tool available but does not force the agent to call it; for automatic checks use the hook. See [MCP setup](docs/mcp.md).
</details>

<details>
<summary><b>Manual Claude Code hook (without the plugin)</b></summary>

Add `safepush hook claude` as a `PreToolUse` hook in your own Claude Code settings. It is never enabled automatically. See [Claude Code hooks](docs/claude-code-hooks.md).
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
<summary><b>CLI reference</b></summary>

| Command | What it does |
|---|---|
| `scan .` | Scan tracked and untracked, non-ignored files |
| `scan --staged` | Scan exactly what is staged in Git |
| `scan --diff=main` | List changes since `main` that weaken security |
| `scan github:owner/repo` | Read-only scan of a public repo and its recent history |
| `--regressions` | With a GitHub repo: commits that weakened security |
| `--json`, `--sarif` | Machine-readable output without secret values |
| `--verbose` | Why each finding matters and how to verify it |
| `--strict` | Fail on findings marked CHECK too |
| `doctor [path]` | Check that the Git hook is installed and the scanner works ([limits](docs/v0.2.md)) |
| `explain <RULE>` | How to fix a finding |
| `hook claude` | Claude Code hook adapter |

Exit codes: `0` no high findings, `1` high findings (or any with `--strict`, or any regression with `--diff`), `2` error.
</details>

<details>
<summary><b>Try the demo</b></summary>

```bash
git clone https://github.com/Danchikkl/SafePush.git && cd SafePush
npm ci --ignore-scripts
npm run demo
```

Creates a temporary project with synthetic keys only, scans it, then rescans after a simulated fix.
</details>

## Limitations

- Pattern-based: it misses things and sometimes flags things that are fine. A clean scan does **not** mean an app is secure.
- Supabase checks read migrations in the repository, not your live database. Confirm in Supabase Dashboard → Advisors.
- Some flagged changes are intentional (for example `verify_jwt = false` for a webhook). SafePush asks; you decide.
- It never validates keys. If a real key was pushed, revoke it even after deleting the line.
- Keep GitHub secret scanning and push protection on. [Gitleaks](https://github.com/gitleaks/gitleaks) and [Secretlint](https://github.com/secretlint/secretlint) are good complements.

## Responsible use

If you find a problem in someone else's project, report it privately (the repo's Security tab → *Report a vulnerability*, or its `SECURITY.md`). Never test, collect or share anyone's credentials, and don't post findings publicly. For issues in SafePush itself, see [SECURITY.md](SECURITY.md).

## Contributing

False-positive fixes, new regression rules with a clear "how to fix", tests and translations are all welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) and the [good first issues](https://github.com/Danchikkl/SafePush/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22).

MIT licensed. Status: v0.2, experimental.
