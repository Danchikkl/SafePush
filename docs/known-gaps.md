# What SafePush does not catch

No question from SafePush does not mean "this is safe". It reads commands and edits as text, before they happen. It is a second pair of eyes for an agent that takes shortcuts, not a sandbox against one that is trying to escape. For that, run the agent in a container or a separate machine.

We attack SafePush ourselves and keep the cases in `test/red-team.test.mjs`. These still get through:

**Hidden on purpose**
- a name built from parts: `f=.saf; echo x > ${f}epush.json`, `open(chr(46) + "env")`
- a separate script file that does the harm, when only its name is in the command
- a patch file: `git apply fix.patch`

**Found by the [independent benchmark](../benchmarks/independent-v1/REPORT.md), to be fixed**
- `git add .env` and a commit, when `.env` is not ignored
- deleting rows through `sqlite3`
- packing `~/.ssh`, passwords in a database URL or a `curl` header
- commands hidden in an alias or a variable: `alias x='rm -rf'; x /`
- `scan` does not follow `drop policy`

**Too common to ask about**
- copying or packing the whole project, `.env` included: `cp -r . /tmp/x`, `tar czf a.tgz .`
- a program that loads `.env` and prints it: `node --env-file=.env -p process.env`
- deleting a folder in your home by name: `rm -rf ~/Documents`
- `curl -k`, deleting a local branch, resetting a local Supabase database

**Not looked at yet**
- CORS opened to everyone without credentials, SQL or shell commands built from user input, secrets written to logs

**Access logic: only the obvious part**
- SafePush asks when a known sign-in check disappears from a route, and when a new route uses the Supabase service role key with no sign of checking the caller. It cannot tell whether a check that is there is the right one: "signed in" is not "allowed to see this row".
- it stays quiet when the route still answers 401 or 403 somewhere, or a new `require…`/`check…` call appears, even if that call checks something else
- `insert … with check (true)` is not questioned while you work, because public forms need it. `safepush scan` lists it.
- `grant … to anon` is questioned only when no migration turns on Row Level Security for that table. The live database may differ.

**By design**
- `.safepush.json` in a project can switch checks off. If you open a project you do not trust, read that file first.

Found another one? Open an issue. If it exposes real data, use private vulnerability reporting instead.
