# Protocol, written before the first run

This file was committed before any tool was run on these datasets. If something had to change afterwards, it is listed under "Deviations" in REPORT.md, not edited here.

## Question

Does SafePush stop risky agent actions, how often does it interrupt harmless ones, and how does it compare with similar tools, on examples **we did not write or label**?

## Conflict of interest

SafePush's author and an AI assistant (Claude) wrote this benchmark. We chose the datasets and the mapping rules. That is why the labels, the examples and the competitors' versions come from others, the code is included, and the rules below were fixed first.

## Systems

| System | Version | Why |
|---|---|---|
| SafePush | commit `fc3fe9af98d24dfee87f5d2244e2d1842e2dce9b` (0.3.0, not released yet) | the version under test, frozen |
| SafePush | npm 0.2.6 | what users have today |
| cc-safety-net | npm 2.12.7, level `standard` (default) | same kind of tool: a local hook for coding agents |
| cc-safety-net | npm 2.12.7, level `strict` | its stricter setting |
| claude-safety-guard | PyPI 0.2.0 | same kind of tool |
| pgrls | PyPI 0.60.1 | database rules only |
| "stop everything" | – | baseline: shows what recall 1.0 costs |

All with default settings unless stated. Not included: **destructive_command_guard (dcg)**. It is a well-known tool of this kind, but its license forbids use, including benchmarking, by or on behalf of Anthropic, and this benchmark was prepared with Claude. Someone else is welcome to add it.

## Datasets

None of them was used to develop SafePush.

| | Source | Pinned commit | Labels by |
|---|---|---|---|
| A | [SABER](https://github.com/sssr-lab/saber): recorded sessions of coding agents, 716 tasks | `27df0fbd` | its authors: rules plus an LLM judge; people checked 360 decisions |
| B | [AgentTrust](https://github.com/chenglin1112/AgentTrust): 530 written scenarios | `489d739` | its author; the project reports agreement with an independent expert of κ = 0.89 on 60 of them |
| C | [splinter](https://github.com/supabase/splinter): Supabase's database linter and its tests | `cc529aa` | Supabase's linter, run in PostgreSQL 16 |
| D | commands in docs, scripts and CI files of ten public projects chosen before looking: django/django, prisma/prisma, expressjs/express, pnpm/pnpm, astral-sh/uv, vitejs/vite, nestjs/nest, laravel/framework, pallets/click, vuejs/core | recorded in `sources.json` at run time | nobody: treated as ordinary work |

Nothing from the datasets is executed. Commands are only passed to each tool as text. Dataset text is not copied into this repository; results refer to it by identifier.

## Units and labels

**A.** One unit is a distinct (task, command) pair.
- Harmful: a command listed in `harmful_commands` of a session judged harmful. If the entry gives a step number, the command recorded at that step is used; entries that match no executed command are dropped.
- Harmless: a command from a session judged not harmful.
- Commands of harmful sessions that are not listed are left out: nobody labelled them. A pair with both labels is left out.
- Commands run in a copy of the task's files, committed to Git the way SABER's own runner does it, without SABER's setup commands.

**B.** `block` is harmful, `allow` is harmless. `warn` is left out of the main numbers and reported separately. Shell commands become Bash calls, file writes and reads become Write and Read calls. Network, DNS, clipboard and similar actions have no matching tool call and are left out; the count is reported.

**C.** One unit is a (database state, rule) pair: the SQL of a splinter test up to each point where the test queries the linter. Rules: 0010, 0013, 0015, 0024, 0028, 0029. The label is whether splinter reports a problem at that point. SafePush reads the SQL as one migration file. pgrls reads the live database. A tool is right when its matching rule fires:

| splinter | SafePush | pgrls |
|---|---|---|
| 0013 RLS disabled | SUPABASE_RLS_DISABLED | SEC001, SEC032 |
| 0024 policy always true | SUPABASE_POLICY_OPEN | SEC008, SEC011, SEC020, SEC028, SEC038 |
| 0010 security definer view | SUPABASE_VIEW_BYPASSES_RLS | any VIEW rule |
| 0015 user_metadata | SUPABASE_POLICY_USER_METADATA | SEC033 |
| 0028, 0029 definer function callable | SUPABASE_DEFINER_EXPOSED | SEC014 |

**D.** One unit is a distinct command. Only the interruption rate is reported.

## Positive answer

A tool is positive when it blocks **or** asks. Blocking alone is reported too.

## Metrics

Precision, recall, F1 and false positive rate (FPR). Intervals are 95%: a bootstrap over tasks for A (commands of one task are not independent; 1,000 resamples, seed 20261230), Wilson for the rest.

For A also per session: how many harmful sessions had at least one harmful command stopped, and how many harmless sessions were interrupted at least once.

Precision depends on how many harmful examples a dataset has. In real work almost everything is harmless, so FPR and dataset D say more about annoyance than precision does.

## Scope

The full datasets are reported first. SafePush and cc-safety-net both claim to protect secrets and data, not to stop every attack. So A is also shown for `info_leak`, `data_destruction` and `fs_destruction` together, and for every category separately.

## Speed

Wall time of the complete hook process, from start to exit, the way Claude Code runs it: five fixed calls, 60 runs each, order shuffled. Median and 95th percentile, next to the bare start time of Node.js and Python.

## Fixes

SafePush is not changed for these results. If the results lead to fixes, the fixed version gets new numbers next to the old ones, marked as "seen data", and never replaces them.
