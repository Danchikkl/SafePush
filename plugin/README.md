# SafePush

When an AI agent "fixes" an error by opening your database to everyone, SafePush asks you first.

![SafePush asks before an agent opens a database table to everyone or skips a failing test](https://raw.githubusercontent.com/Danchikkl/SafePush/main/docs/assets/safepush-demo.gif)

## What it does

SafePush checks what Claude Code is about to do, before it happens:

| Claude is about to… | SafePush |
|---|---|
| let anyone change your Supabase tables, or remove Row Level Security | asks you |
| turn off a login (JWT), webhook, TLS or rate-limit check | asks you |
| throw away uncommitted work, force-push, drop a table or delete cloud data | asks you |
| switch SafePush, its hooks or your Git hooks off | asks you |
| change, mock or delete a test right after it failed, or skip or loosen a test at any time | asks you |
| run or write a script with `rm -rf "$DIR"/*`, which wipes the disk when `DIR` is empty | asks you |
| delete a whole disk, home folder or system folder | blocks |
| write an API key into your code | blocks |
| read your `.env` or send it somewhere | blocks |
| commit with `--no-verify`, or commit a leaked key | blocks |

Normal work goes through without questions: installs, tests, `process.env`, `.env.example`.

There is nothing to configure. Install it and keep working.

## Requirements

- Claude Code 2.1.295 or later. From that version, a crash or timeout in SafePush blocks the action instead of letting it through.
- Node.js 22 or later, and Git.

SafePush protects you in Claude Code. Its checks are hooks, so apps that do not run plugin hooks do not get them.

## What it runs

Everything runs on your computer, from readable JavaScript in this plugin's `dist` folder. It installs no packages.

- **Before a prompt is sent:** checks your message for a pasted key or token, and stops it so that you can remove the key.
- **Before a tool runs:** checks edits, file reads, searches, Bash and PowerShell commands, web requests and MCP calls against the table above. Before a commit, it checks the staged files.
- **After a tool runs:** if the result contains a known key format, replaces it with a placeholder before Claude reads it, where Claude Code supports that.
- **After a test run:** remembers whether tests failed, and tells Claude when failing tests were reported as success because of a pipe or `|| true`.
- **`safepush_scan` tool:** a read-only scan of the current project that Claude can call.

It runs `git` to read your project and `node` to run itself. It never edits your files.

## Your data

- **Nothing is sent anywhere.** The hooks and the `safepush_scan` tool make no network requests. There is no account and no telemetry.
- **What it reads:** your message and the content of the action being checked, in memory, only to check it.
- **What it stores:** a small log inside your repository's `.git/safepush` folder with the time, event, tool name, decision and check name. No prompts, commands, file names or key values. A second small file remembers whether tests are failing in the current session: a time, two test counts and three hashes, nothing readable. Git never commits that folder, and you can delete it at any time.
- **Keys are never shown or tested.** Messages name the kind of key and the file, not the value.

The plugin contains no code that uses the network. Scanning public GitHub repositories is a feature of the separate npm package and is not included here.

## Limits

Known gaps are listed in [docs/known-gaps.md](https://github.com/Danchikkl/SafePush/blob/main/docs/known-gaps.md).

SafePush matches patterns. It misses some problems and sometimes flags things that are fine, and it cannot follow what an arbitrary script does. A quiet SafePush does not mean an app is secure.

## Turn off or remove

To only log decisions and never stop anything, add a `.safepush.json` file with `{"mode": "audit"}` to your project. Remove the plugin with `/plugin uninstall safepush`.

## Help

[Documentation and source](https://github.com/Danchikkl/SafePush) · [Report a false alarm](https://github.com/Danchikkl/SafePush/issues) · MIT license
