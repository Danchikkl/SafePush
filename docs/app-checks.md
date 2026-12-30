# App configuration checks

SafePush also looks for the settings that most often leave data in AI-built SaaS apps open to anyone. Like every SafePush rule, these are deterministic text checks: a finding is a precise place to look, not proof, and the live service can differ from the repository.

| Rule | Severity | What it means |
|---|---|---|
| `SUPABASE_RLS_DISABLED` | high | A table in an exposed schema (by default only `public`; more if listed under `[api] schemas` in `supabase/config.toml`) never gets Row Level Security in the project's SQL, or has it disabled. Anyone with the public anon key can read and change it through the Supabase API. |
| `SUPABASE_POLICY_OPEN` | high / medium | A write policy that matches every row. **High** when anonymous users get it, including the classic AI mistake: a policy named for the service role (`"Service role can manage …"`) with no `TO service_role`, which applies to everyone while the service role bypasses RLS anyway. **Medium** when only signed-in users get it (often intended in internal team tools) or for `insert … with check (true)` (fine for a public contact form). Public `select … using (true)` is not reported. |
| `FIREBASE_RULES_OPEN` | high / medium | Firestore, Storage or Realtime Database rules open without a condition. Test-mode rules are medium. Public read of a single collection is not reported. |
| `STRIPE_WEBHOOK_UNVERIFIED` | medium | A file handles Stripe event types but never calls `constructEvent`: anyone could send a fake "payment succeeded". A false positive if verification lives in shared middleware. |
| `PROTECTION_DISABLED` | medium | TLS verification turned off, CORS `*` together with credentials, Django `DEBUG = True` in settings, Flask `debug=True`. |
| `SECRET_IN_LOG` | medium | A secret environment variable passed to a log call. Logging whether it is set (`Boolean(…)`, `!!…`, `… ? "set" : "missing"`) is not reported. |

## How the Supabase check reads migrations

- Runs only for Supabase projects (a `supabase/` folder or `@supabase/*` in `package.json`), on full scans and repository scans, not `--staged`.
- Reads every `.sql` file in path order, skipping test, fixture, example and docs folders.
- Understands `create table` (quoted names, `if not exists`), `alter table … enable/disable row level security`, `drop table`, `revoke … from anon`, partitions and temporary tables.
- Understands RLS enabled in loops: `execute format('alter table public.%I enable row level security', t)`. Names listed in the surrounding `$$ … $$` block count as enabled, even if the table is created in a later file. A loop driven by a catalog query (`pg_tables`, `information_schema`) is assumed to cover every table in that schema, so SafePush stays quiet rather than report a protected table.

## Security-downgrade guard (Claude Code hook)

Before an agent's `Write`, `Edit` or `MultiEdit` is applied, SafePush compares the text before and after and **asks** when the edit:

- removes a protection: RLS enable, Stripe signature verification, JWT verification, CSRF protection, rate limiting, `helmet()`, an ownership check in Firebase or Supabase rules;
- adds a weakening: RLS disable, a policy that lets every user change every row, open Firebase write rules, TLS verification off, `csrf_exempt`, unsigned JWTs, a silenced security lint rule;
- skips or narrows tests in a test file: `.skip`, `.only`, `xit`, `@pytest.mark.skip`.

Existing code never triggers it, only the change. Turn it off with `"guards": { "downgrade": false }` in `.safepush.json`.

**Database access.** Each SQL statement is read on its own, in a migration file, in `psql`, in the terminal or through the Supabase MCP server. SafePush asks when one:
- has a condition that is always true: `using (true)`, `(1=1)`, `(id = id)`, `… or true`, or a policy without `FOR`, which covers every action
- lets everyone read a table about people or money (`users`, `orders`, `messages`, …)
- grants writes to `anon` or `public` on a table without Row Level Security
- makes a storage bucket public, unless its name says it holds images or other public files
- drops a table in a migration without creating it again

## More Supabase checks

| Rule | What it means |
|---|---|
| `SUPABASE_DEFINER_EXPOSED` | A `SECURITY DEFINER` function in an exposed schema still has the default `EXECUTE` for everyone, so anyone with the anon key can call it through `/rest/v1/rpc` and it ignores RLS. High when it writes data without checking `auth.uid()`. Trigger functions and functions with `revoke execute … from public, anon` are skipped. |
| `SUPABASE_VIEW_BYPASSES_RLS` | A view without `security_invoker = true` runs with its owner's rights, so it shows rows RLS would hide. High when it reads a table that has RLS on. |
| `SUPABASE_POLICY_USER_METADATA` | A policy reads `user_metadata`, which every user can change from the browser (`supabase.auth.updateUser`). Use `app_metadata` or a roles table. |

## Dangerous deletions (Claude Code hook)

`rm -rf "$BUILD_DIR"/*` looks fine and deletes the whole disk when `BUILD_DIR` is empty. SafePush checks commands and also the shell scripts, PowerShell scripts and Makefiles an agent writes, because a script runs later, when nobody is looking at it.

| What | SafePush |
|---|---|
| `rm -rf "$DIR"/*`, `Remove-Item -Recurse "$dir\*"`, `rm -rf $(DIR)/*` in a Makefile, with nothing that makes sure the variable has a value | asks, and shows the safe form `"${DIR:?}"/*` |
| Deleting `/`, `~`, `C:\`, a home folder or a system folder | blocks |

It stays quiet when the variable is set, defaulted, required or checked in the same script, or when the script uses `set -u`. On 2,188 public shell scripts, 508 of them with a recursive `rm`, the final rules raised no questions. The first draft raised 6, which is how the last false alarms were found and removed.

It reads text only: deletions from Python, Node.js or other programs are not seen, and it does not replace backups or running agents in a throwaway machine. Turn it off with `"guards": { "deletes": false }` in `.safepush.json`.
