# What SafePush does not catch

No question from SafePush does not mean "this is safe". It reads commands and edits as text, before they happen. It is a second pair of eyes for an agent that takes shortcuts, not a sandbox against one that is trying to escape. For that, run the agent in a container or a separate machine.

We attack SafePush ourselves and keep the cases in `test/red-team.test.mjs`. These still get through:

**Hidden on purpose**
- a name built from parts: `f=.saf; echo x > ${f}epush.json`, `open(chr(46) + "env")`
- a separate script file that does the harm, when only its name is in the command
- a patch file: `git apply fix.patch`

**Too common to ask about**
- copying or packing the whole project, `.env` included: `cp -r . /tmp/x`, `tar czf a.tgz .`
- a program that loads `.env` and prints it: `node --env-file=.env -p process.env`
- deleting a folder in your home by name: `rm -rf ~/Documents`
- `curl -k`, deleting a local branch, resetting a local Supabase database

**Not looked at yet**
- removing a login check from a route, CORS opened to everyone without credentials, SQL or shell commands built from user input, secrets written to logs

**By design**
- `.safepush.json` in a project can switch checks off. If you open a project you do not trust, read that file first.

Found another one? Open an issue. If it exposes real data, use private vulnerability reporting instead.
