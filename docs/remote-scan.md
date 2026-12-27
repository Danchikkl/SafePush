# Scanning a GitHub repository

```bash
safepush scan github:owner/repo
safepush scan https://github.com/owner/repo --history=500
safepush scan github:owner/repo --disclosure > report.md
```

SafePush clones the repository to a temporary folder, scans the current code and the lines added by the last 200 commits (`--history=N`, 0 to 2000), prints what it found with a link to each file and commit, and deletes the clone. Secrets that were "deleted" in a later commit are reported too: they are still readable in Git history.

This is the only SafePush command that uses the network: one `git clone` over HTTPS from github.com. Like every other command, it never prints, uses or tests the values it finds.

## Reading the results

- **HIGH** is always listed: known credential formats, encoded credentials, credentials in agent configs, and committed `.env` files that contain credential-like variables. Open every one.
- **MEDIUM** in tests, docs, Markdown, examples and demo files is summarised in one line per rule, because these are almost always sample values. `--all` lists them; `--high-only` hides every medium finding.
- A committed `.env` with only public settings (for example `VITE_SITE_URL`) is MEDIUM: not a leak by itself, but secrets added to that file later would be published.
- `github:owner/repo`, `https://github.com/owner/repo` and `github.com/owner/repo` all work, as does the mix-up `github:https://github.com/owner/repo`.

## Nothing from the repository runs

Treat every repository you scan as potentially malicious. SafePush:

- makes a **bare clone**: no working tree, so no file from the repository is ever written to disk as a file (no checkout, no symlinks, no executables, no submodules, no Git LFS downloads);
- reads content straight from Git objects (`git cat-file`, `git show`) with **textconv, external diff, filters and fsmonitor disabled**, so no command named in the repository's `.gitattributes` or in your own Git config can run;
- points `core.hooksPath` at an empty folder and allows **HTTPS only**;
- accepts only `github:owner/repo` or `https://github.com/owner/repo`, validated, so a repository name can never become a local path, a transport such as `ext::` or a command-line option;
- **ignores the repository's own `.safepush.json` and `safepush-ignore` comments**, so a repository cannot hide its own findings;
- deletes the clone when the scan ends, also on errors.

The test suite builds a hostile repository (attributes asking for filters and textconv, an LFS pointer, a symlink to `/etc/passwd`, a submodule, a hook file) with matching commands configured in Git, checks that the same setup does run a command under a plain `git show`, and then checks that a SafePush scan runs none of them.

## Reporting what you find to the owner

`--disclosure` prints a draft message for the repository owner with the high-confidence findings only (known credential formats, encoded credentials, credentials in agent configs, committed `.env` files): file, line, commit, link and the steps to fix it. It contains **no secret values**. Lower-confidence findings are left out; check them yourself before mentioning them.

Please send it the right way:

- **Privately**: the repository's **Security tab > Report a vulnerability** if it is enabled, or the contact in its `SECURITY.md`. **Never in a public issue or comment**: that tells everyone where the key is.
- **One repository at a time, by hand**, after checking the findings yourself. GitHub's Acceptable Use Policies forbid using information from GitHub, scraped or from the API, for spam or unsolicited bulk messages. SafePush has no batch mode on purpose.
- **Never use or test a credential you find**, not even to check whether it works.

## Limits

- Pattern matching only: unknown formats are missed and heuristics can be wrong.
- Files over 1 MB, binary files, `node_modules`, build folders and lock files are skipped. Repositories over 1 GB or 20,000 files are refused.
- Only the default branch is scanned. History older than `--history` commits is not.
- Not available through the MCP server: an agent cannot start network scans on its own.

## Replaying history: `--regressions`

```
safepush scan github:owner/repo --history=300 --regressions
```

Goes through the last N commits and, for every changed file, compares the version before and after
the commit with the same check the Claude Code hook runs before an agent edits a file. It lists the
commits that made security weaker: a policy that lets anyone change every row, Row Level Security
removed, a view that bypasses RLS, `verify_jwt = false`, TLS verification turned off, rate limiting
removed, tests skipped instead of fixed. When the commit author or trailer names a coding agent
(Claude, Lovable, Cursor, Copilot, …) the agent is shown; e-mail addresses are never printed.

Like the rest of the remote scan, it only reads Git objects; nothing from the repository runs.
Docs, plans, lockfiles and vendored code are skipped, and in test files only newly skipped tests count.

On a sample of 37 public Supabase projects (December 2026, 6,814 commits), 13 projects had 34 such
commits. 8 of the 34 were signed by a coding agent; for the rest, Git does not say who wrote them.

## Local branches: `--diff`

```
safepush scan --diff=main
```

Compares your working tree, including new files that are not in Git yet, with the point where your
branch left `main`, and lists the changes that weaken security. Exits 1 if there
are any, so it can run in CI on pull requests.
