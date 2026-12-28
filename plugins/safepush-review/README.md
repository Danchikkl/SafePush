# SafePush Review

AI coding tools sometimes make an error go away by removing the protection that caused it. A "permission denied" becomes a policy that lets everyone change every row. A failing test becomes a skipped test. The app works again, so nobody notices.

SafePush Review helps Claude notice.

## What you can ask

- "Review my changes before I merge. Did anything get less secure?"
- "Check this migration. Who can read and change these tables?"
- "I get *new row violates row-level security policy*. Fix it without opening the table."
- "Did we fix this test, or just make it pass?"

You can ask in a project folder, or paste a diff, a migration or a file into the chat.

## What it does

The plugin adds two skills. Claude uses them by itself when they fit.

| Skill | What it helps with |
|---|---|
| `review-changes` | Compares code before and after a change and reports what got weaker: open Supabase or Firebase rules, disabled login, webhook or certificate checks, skipped or loosened tests, keys in code. Each finding says who could do what, and how to fix it. |
| `fix-access-errors` | When a request is refused, finds the real cause and fixes it with the narrowest access that works, instead of opening the table to everyone. |

## What it does not do

- It gives Claude instructions. It does not block anything by itself, and Claude can miss a problem. A clean review does not mean an app is secure.
- It reads your code, not your live database. Claude will tell you what to confirm in your Supabase or Firebase dashboard.

## Your data

The plugin contains only text instructions and an icon. It has no programs, hooks, servers or network access of its own, and it collects nothing. Claude works with the code you give it, under your own Claude settings.

## Help

Questions and mistakes: [SafePush on GitHub](https://github.com/Danchikkl/SafePush/issues). The same project has a separate open-source tool for Claude Code that checks actions before they happen.

MIT license.
