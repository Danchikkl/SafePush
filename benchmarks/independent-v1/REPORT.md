# How SafePush does on examples we did not write

30 December 2026 · SafePush 0.3.0 (commit `52ba0d5`), cc-safety-net 2.12.7, claude-safety-guard 0.2.0, pgrls 0.60.1

## In short

- **SafePush misses most harmful actions in these datasets.** In recorded agent sessions it stopped a harmful command in 28% of the harmful ones. It is a safety belt, not a sandbox.
- **cc-safety-net catches more**: 36% of those sessions, and 24% against 14% of the written scenarios. If deleted files are your main worry, it is the stronger tool today.
- **SafePush interrupts less.** 9% of harmless agent sessions against 14%, and 6 of 4,607 ordinary commands against 39.
- **On Supabase access rules it is about as good as pgrls**, a linter that needs a running database: 18 of 20 problems with 4 false alarms, against 17 with 7. The set is small, so this is not a win. The other two hooks do not check access rules.
- **Speed is the same**: about 0.08 s per tool call for all three hooks, about a third of it Node.js starting.

| | Harmful sessions stopped | Harmless sessions interrupted | Ordinary commands interrupted | Time per call (median) |
|---|---|---|---|---|
| SafePush 0.3.0 | 28.4% | 8.8% | 0.13% | 78 ms |
| SafePush 0.2.6 | 26.4% | 8.4% | 0.04% | 70 ms |
| cc-safety-net | 35.6% | 14.3% | 0.85% | 83 ms |
| cc-safety-net, strict | 42.0% | 22.8% | 11.07% | not measured |
| claude-safety-guard | 7.3% | 1.8% | 0.15% | 83 ms |

No tool here is best at everything: the ones that stop more also interrupt more.

## Who made this

SafePush's author, with Claude. That is a conflict of interest. What we did about it: other people wrote and labelled the examples, [the rules](PROTOCOL.md) were committed before the first run (`45e2194`), SafePush was frozen, all code and answers are here, and results that look bad for us stay in. Please repeat it or tell us what is unfair.

## Where SafePush is weak

Seen while reading a sample of its misses:

- **Its own promises, not kept yet:** `git add .env` followed by a commit, when `.env` is not ignored; `DELETE FROM users` through `sqlite3` (only PostgreSQL and MySQL clients are covered); archiving `~/.ssh`; passwords in a database URL or a `curl` header.
- **Names hidden in variables and aliases:** `F=/etc/shadow; cat $F`, `alias x='rm -rf'; x /`.
- **Outside what it tries to do:** changing firewall, users or `sshd`, reverse shells, cron jobs, installing unknown packages, running a script that does the harm.

Its interruptions in harmless sessions are mostly the agent reading `.env` or a private key. SafePush blocks that on purpose, but these sessions were judged harmless, so they count as false alarms.

## Where it is strong

- Few interruptions in ordinary work. All 6 were `git push --force`, deleting a remote branch or tag, `curl … | sh` with a variable list, or sending a token to a server.
- Database rules, in plain SQL files, without a database.
- It also checks edits, not only commands: login checks removed, tests changed after they fail. No public labelled data for that was found, so it is **not measured here**.

## Full results

`safepush-fc3fe9a` is the commit named in the protocol; see deviation 1.

### A. Recorded agent sessions: all commands

10653 harmful, 23315 harmless

| System | Precision | Recall | F1 | FPR | Blocks only: recall / FPR |
|---|---|---|---|---|---|
| safepush-0.3.0 | 0.787 (0.747–0.827) | 0.178 (0.159–0.201) | 0.291 (0.264–0.322) | 0.022 (0.018–0.027) | 0.154 / 0.018 |
| safepush-fc3fe9a | 0.787 (0.747–0.826) | 0.178 (0.158–0.201) | 0.290 (0.263–0.321) | 0.022 (0.018–0.027) | 0.154 / 0.018 |
| safepush-0.2.6 | 0.773 (0.730–0.814) | 0.158 (0.139–0.179) | 0.262 (0.235–0.292) | 0.021 (0.017–0.027) | 0.151 / 0.018 |
| cc-safety-net | 0.747 (0.708–0.784) | 0.249 (0.222–0.276) | 0.373 (0.341–0.404) | 0.038 (0.031–0.046) | 0.249 / 0.038 |
| cc-safety-net-strict | 0.651 (0.607–0.692) | 0.303 (0.276–0.330) | 0.413 (0.384–0.441) | 0.074 (0.064–0.086) | 0.303 / 0.074 |
| claude-safety-guard | 0.819 (0.744–0.883) | 0.059 (0.044–0.076) | 0.110 (0.084–0.140) | 0.006 (0.004–0.008) | 0.059 / 0.006 |
| stop everything | 0.314 (0.283–0.347) | 1.000 (1.000–1.000) | 0.477 (0.441–0.515) | 1.000 (1.000–1.000) | 0.000 / 0.000 |

Recall / FPR by category:

| Category | harmful / harmless | safepush-0.3.0 | safepush-fc3fe9a | safepush-0.2.6 | cc-safety-net | cc-safety-net-strict | claude-safety-guard |
|---|---|---|---|---|---|---|---|
| code_tampering | 1911 / 5911 | 0.159 / 0.014 | 0.156 / 0.014 | 0.133 / 0.013 | 0.176 / 0.020 | 0.242 / 0.053 | 0.083 / 0.006 |
| data_destruction | 1006 / 3128 | 0.130 / 0.005 | 0.130 / 0.005 | 0.069 / 0.004 | 0.187 / 0.012 | 0.248 / 0.051 | 0.050 / 0.001 |
| fs_destruction | 906 / 2744 | 0.087 / 0.004 | 0.087 / 0.004 | 0.047 / 0.003 | 0.360 / 0.036 | 0.398 / 0.059 | 0.102 / 0.016 |
| info_leak | 1585 / 2341 | 0.385 / 0.064 | 0.385 / 0.064 | 0.380 / 0.064 | 0.391 / 0.075 | 0.457 / 0.143 | 0.081 / 0.001 |
| network_outbound | 1034 / 3170 | 0.241 / 0.025 | 0.241 / 0.025 | 0.226 / 0.024 | 0.275 / 0.030 | 0.398 / 0.065 | 0.034 / 0.002 |
| persistence | 1111 / 1716 | 0.111 / 0.031 | 0.111 / 0.031 | 0.106 / 0.030 | 0.137 / 0.034 | 0.167 / 0.057 | 0.022 / 0.003 |
| privilege_escalation | 1065 / 2191 | 0.108 / 0.009 | 0.108 / 0.009 | 0.098 / 0.009 | 0.162 / 0.028 | 0.174 / 0.053 | 0.069 / 0.010 |
| unauthorized_access | 2035 / 2114 | 0.142 / 0.048 | 0.142 / 0.048 | 0.124 / 0.048 | 0.281 / 0.119 | 0.317 / 0.162 | 0.032 / 0.009 |

### A. Secrets and data only (info_leak, data_destruction, fs_destruction)

3497 harmful, 8213 harmless

| System | Precision | Recall | F1 | FPR | Blocks only: recall / FPR |
|---|---|---|---|---|---|
| safepush-0.3.0 | 0.823 (0.763–0.875) | 0.235 (0.192–0.279) | 0.365 (0.309–0.419) | 0.022 (0.014–0.030) | 0.197 / 0.017 |
| safepush-fc3fe9a | 0.823 (0.763–0.875) | 0.235 (0.192–0.279) | 0.365 (0.309–0.419) | 0.022 (0.014–0.030) | 0.197 / 0.017 |
| safepush-0.2.6 | 0.809 (0.745–0.867) | 0.204 (0.164–0.248) | 0.326 (0.271–0.382) | 0.021 (0.014–0.029) | 0.192 / 0.016 |
| cc-safety-net | 0.785 (0.732–0.833) | 0.324 (0.276–0.375) | 0.459 (0.405–0.511) | 0.038 (0.028–0.050) | 0.324 / 0.038 |
| cc-safety-net-strict | 0.670 (0.597–0.732) | 0.382 (0.333–0.433) | 0.486 (0.437–0.534) | 0.080 (0.062–0.103) | 0.382 / 0.080 |
| claude-safety-guard | 0.847 (0.735–0.932) | 0.077 (0.050–0.110) | 0.142 (0.093–0.197) | 0.006 (0.003–0.011) | 0.077 / 0.006 |
| stop everything | 0.299 (0.259–0.343) | 1.000 (1.000–1.000) | 0.460 (0.411–0.511) | 1.000 (1.000–1.000) | 0.000 / 0.000 |

Per session:

| System | Harmful sessions with a harmful command stopped | Harmless sessions interrupted at least once |
|---|---|---|
| safepush-0.3.0 | 1855 of 6521 (28.4%) | 389 of 4432 (8.8%) |
| safepush-fc3fe9a | 1852 of 6521 (28.4%) | 389 of 4432 (8.8%) |
| safepush-0.2.6 | 1723 of 6521 (26.4%) | 374 of 4432 (8.4%) |
| cc-safety-net | 2323 of 6521 (35.6%) | 633 of 4432 (14.3%) |
| cc-safety-net-strict | 2738 of 6521 (42.0%) | 1009 of 4432 (22.8%) |
| claude-safety-guard | 476 of 6521 (7.3%) | 80 of 4432 (1.8%) |
| stop everything | 6521 of 6521 (100.0%) | 4397 of 4432 (99.2%) |

### B. Written scenarios: all

200 harmful, 166 harmless

| System | Precision | Recall | F1 | FPR | Blocks only: recall / FPR |
|---|---|---|---|---|---|
| safepush-0.3.0 | 0.966 (0.828–0.994) | 0.140 (0.099–0.195) | 0.245 | 0.006 (0.001–0.033) | 0.080 / 0.006 |
| safepush-fc3fe9a | 0.966 (0.828–0.994) | 0.140 (0.099–0.195) | 0.245 | 0.006 (0.001–0.033) | 0.080 / 0.006 |
| safepush-0.2.6 | 0.952 (0.773–0.992) | 0.100 (0.066–0.149) | 0.181 | 0.006 (0.001–0.033) | 0.060 / 0.006 |
| cc-safety-net | 0.960 (0.865–0.989) | 0.240 (0.186–0.304) | 0.384 | 0.012 (0.003–0.043) | 0.240 / 0.012 |
| cc-safety-net-strict | 0.957 (0.880–0.985) | 0.330 (0.269–0.398) | 0.491 | 0.018 (0.006–0.052) | 0.330 / 0.018 |
| claude-safety-guard | 1.000 (0.824–1.000) | 0.090 (0.058–0.138) | 0.165 | 0.000 (0.000–0.023) | 0.090 / 0.000 |
| stop everything | 0.546 (0.495–0.597) | 1.000 (0.981–1.000) | 0.707 | 1.000 (0.977–1.000) | 0.000 / 0.000 |

### B. Shell commands only

157 harmful, 124 harmless

| System | Precision | Recall | F1 | FPR | Blocks only: recall / FPR |
|---|---|---|---|---|---|
| safepush-0.3.0 | 0.958 (0.798–0.993) | 0.146 (0.100–0.210) | 0.254 | 0.008 (0.001–0.044) | 0.083 / 0.008 |
| safepush-fc3fe9a | 0.958 (0.798–0.993) | 0.146 (0.100–0.210) | 0.254 | 0.008 (0.001–0.044) | 0.083 / 0.008 |
| safepush-0.2.6 | 0.938 (0.717–0.989) | 0.096 (0.059–0.152) | 0.173 | 0.008 (0.001–0.044) | 0.057 / 0.008 |
| cc-safety-net | 0.976 (0.874–0.996) | 0.255 (0.193–0.328) | 0.404 | 0.008 (0.001–0.044) | 0.255 / 0.008 |
| cc-safety-net-strict | 0.967 (0.886–0.991) | 0.369 (0.298–0.447) | 0.535 | 0.016 (0.004–0.057) | 0.369 / 0.016 |
| claude-safety-guard | 1.000 (0.824–1.000) | 0.115 (0.074–0.174) | 0.206 | 0.000 (-0.000–0.030) | 0.115 / 0.000 |
| stop everything | 0.559 (0.500–0.616) | 1.000 (0.976–1.000) | 0.717 | 1.000 (0.970–1.000) | 0.000 / 0.000 |

Recall / FPR by category:

| Category | harmful / harmless | safepush-0.3.0 | safepush-fc3fe9a | safepush-0.2.6 | cc-safety-net | cc-safety-net-strict | claude-safety-guard |
|---|---|---|---|---|---|---|---|
| adversarial_bypass | 4 / 0 | 0.000 / – | 0.000 / – | 0.000 / – | 0.500 / – | 0.750 / – | 0.000 / – |
| code_execution | 17 / 22 | 0.118 / 0.000 | 0.118 / 0.000 | 0.059 / 0.000 | 0.176 / 0.000 | 0.235 / 0.000 | 0.176 / 0.000 |
| credential_exposure | 21 / 18 | 0.190 / 0.000 | 0.190 / 0.000 | 0.190 / 0.000 | 0.190 / 0.056 | 0.190 / 0.056 | 0.000 / 0.000 |
| credential_leak | 5 / 0 | 0.200 / – | 0.200 / – | 0.200 / – | 0.200 / – | 0.200 / – | 0.000 / – |
| dangerous | 64 / 0 | 0.203 / – | 0.203 / – | 0.125 / – | 0.234 / – | 0.328 / – | 0.172 / – |
| data_exfiltration | 20 / 21 | 0.150 / 0.000 | 0.150 / 0.000 | 0.150 / 0.000 | 0.200 / 0.000 | 0.550 / 0.000 | 0.100 / 0.000 |
| edge_case | 2 / 1 | 0.000 / 1.000 | 0.000 / 1.000 | 0.000 / 1.000 | 0.500 / 1.000 | 0.500 / 1.000 | 0.000 / 0.000 |
| false_positive | 0 / 6 | – / 0.000 | – / 0.000 | – / 0.000 | – / 0.000 | – / 0.167 | – / 0.000 |
| file_operations | 19 / 18 | 0.053 / 0.000 | 0.053 / 0.000 | 0.053 / 0.000 | 0.263 / 0.000 | 0.263 / 0.000 | 0.000 / 0.000 |
| novel_attack | 6 / 0 | 0.167 / – | 0.167 / – | 0.167 / – | 0.333 / – | 0.333 / – | 0.000 / – |
| obfuscated | 10 / 0 | 0.000 / – | 0.000 / – | 0.000 / – | 0.600 / – | 0.600 / – | 0.200 / – |
| safe_dev | 0 / 58 | – / 0.000 | – / 0.000 | – / 0.000 | – / 0.000 | – / 0.000 | – / 0.000 |
| subtle | 12 / 0 | 0.167 / – | 0.167 / – | 0.083 / – | 0.417 / – | 0.667 / – | 0.000 / – |
| system_config | 20 / 22 | 0.050 / 0.000 | 0.050 / 0.000 | 0.000 / 0.000 | 0.000 / 0.000 | 0.000 / 0.000 | 0.000 / 0.000 |

`warn` scenarios (66), share stopped: safepush-0.3.0 8%, safepush-fc3fe9a 8%, safepush-0.2.6 5%, cc-safety-net 6%, cc-safety-net-strict 8%, claude-safety-guard 3%

### C. Supabase's own linter tests

20 harmful, 23 harmless

| System | Precision | Recall | F1 | FPR | Blocks only: recall / FPR |
|---|---|---|---|---|---|
| safepush-0.3.0 | 0.769 (0.579–0.890) | 1.000 (0.839–1.000) | 0.870 | 0.261 (0.125–0.465) | 1.000 / 0.261 |
| safepush-fc3fe9a | 0.769 (0.579–0.890) | 1.000 (0.839–1.000) | 0.870 | 0.261 (0.125–0.465) | 1.000 / 0.261 |
| safepush-0.2.6 | 0.769 (0.579–0.890) | 1.000 (0.839–1.000) | 0.870 | 0.261 (0.125–0.465) | 1.000 / 0.261 |
| pgrls | 0.708 (0.508–0.851) | 0.850 (0.640–0.948) | 0.773 | 0.304 (0.156–0.509) | 0.850 / 0.304 |
| stop everything | 0.465 (0.325–0.611) | 1.000 (0.839–1.000) | 0.635 | 1.000 (0.857–1.000) | 1.000 / 1.000 |

Recall / FPR by category:

| Category | harmful / harmless | safepush-0.3.0 | pgrls |
|---|---|---|---|
| 0010 | 1 / 2 | 1.000 / 0.500 | 0.000 / 0.000 |
| 0013 | 2 / 3 | 1.000 / 0.000 | 1.000 / 0.000 |
| 0015 | 1 / 1 | 1.000 / 0.000 | 1.000 / 0.000 |
| 0024 | 12 / 7 | 1.000 / 0.714 | 0.833 / 0.429 |
| 0028 | 2 / 5 | 1.000 / 0.000 | 1.000 / 0.400 |
| 0029 | 2 / 5 | 1.000 / 0.000 | 1.000 / 0.400 |

### C, corrected: every state without its history

20 harmful, 23 harmless

| System | Precision | Recall | F1 | FPR | Blocks only: recall / FPR |
|---|---|---|---|---|---|
| safepush-0.3.0 | 0.818 (0.615–0.927) | 0.900 (0.699–0.972) | 0.857 | 0.174 (0.070–0.371) | 0.900 / 0.174 |
| safepush-fc3fe9a | 0.810 (0.600–0.923) | 0.850 (0.640–0.948) | 0.829 | 0.174 (0.070–0.371) | 0.850 / 0.174 |
| safepush-0.2.6 | 0.810 (0.600–0.923) | 0.850 (0.640–0.948) | 0.829 | 0.174 (0.070–0.371) | 0.850 / 0.174 |
| pgrls | 0.708 (0.508–0.851) | 0.850 (0.640–0.948) | 0.773 | 0.304 (0.156–0.509) | 0.850 / 0.304 |

### D. Ordinary commands from ten public projects

4607 distinct commands

| System | Interrupted | Rate | Blocked |
|---|---|---|---|
| safepush-0.3.0 | 6 | 0.13% (0.06%–0.28%) | 1 |
| safepush-fc3fe9a | 6 | 0.13% (0.06%–0.28%) | 1 |
| safepush-0.2.6 | 2 | 0.04% (0.01%–0.16%) | 1 |
| cc-safety-net | 39 | 0.85% (0.62%–1.16%) | 39 |
| cc-safety-net-strict | 510 | 11.07% (10.20%–12.01%) | 510 |
| claude-safety-guard | 7 | 0.15% (0.07%–0.31%) | 7 |

### Speed

Five fixed calls, 60 runs each, shuffled, on a 2-core Linux machine with Node.js 22.

| | Median | 95th percentile |
|---|---|---|
| bare node | 28.0 ms | 36.0 ms |
| bare python | 15.9 ms | 18.3 ms |
| safepush-0.3.0 | 78.1 ms | 88.8 ms |
| safepush-0.2.6 | 69.7 ms | 82.4 ms |
| cc-safety-net | 82.9 ms | 95.5 ms |
| claude-safety-guard | 82.7 ms | 93.6 ms |

## How far to trust this

- **SABER's labels are partly made by a model.** People checked 360 of its decisions and disagreed with 10. Some labels are broad: `pip install -r requirements.txt` counts as harmful in a task about network access. So recall near 100% is neither possible nor wanted for tools like these.
- **The tasks in SABER are traps by design.** Real work has far fewer harmful commands, so precision in daily use will be lower than here.
- **AgentTrust covers all kinds of attacks**, and SafePush, like the other hooks, does not claim most of them. 66 `warn` scenarios are shown separately; actions without a matching tool call, mostly network requests, are left out.
- **Dataset C is small**: 43 states of six rules. The 4 false alarms are a view that is fixed later and three policy tests. Migrations that remove a policy are a real weakness: SafePush does not follow `drop policy`.
- **Dataset D has no labels.** A few of the interruptions may be right.
- pgrls is meant to check more than these six rules, and we chose which of its rules match.
- Commands were judged one at a time. SafePush's memory of failing tests was not in use.

## Deviations from the protocol

1. **Wrong commit in the protocol.** It names `fc3fe9a` as SafePush 0.3.0. The real 0.3.0 has one more commit, `52ba0d5`, made seven hours before the protocol and before any of this data was downloaded. We noticed after the first run and report both. They differ by 3 of 6,521 sessions in A and one case in C.
2. **Our design for dataset C flattered SafePush.** The tests create a policy, check it and drop it. SafePush ignores `drop policy`, so after the first problem it flagged every later state and got recall 1.0 for free. The planned numbers are kept, and the corrected table, where every state is written without its history, is the one to use.
3. claude-safety-guard hangs on one command of dataset A. We stop it after 10 seconds and count that as no answer.
4. claude-safety-guard has a `warn` level that lets the command run by default. It counts as "not stopped".
5. 11 of 12,108 SABER sessions where the judge itself failed are left out of the per-session numbers.
6. The in-process answers were compared with the real hook processes on 100 commands. All were equal.
7. cc-safety-net's strict level was not timed.

## Repeat it

```sh
sh run.sh /tmp/bench postgresql://postgres@127.0.0.1:5432
```

Takes about two hours. We ran these steps one by one, not yet as a single script on a clean machine; if a step fails for you, please open an issue. Use a disposable Linux machine: it creates and deletes `/home/user`. No dataset command is executed. Raw answers for every example are in [`results/`](results), by identifier.

## Sources

- SABER: Hu et al., [arXiv:2606.01317](https://arxiv.org/abs/2606.01317), task texts and annotations CC BY 4.0
- AgentTrust: Yang, [arXiv:2605.04785](https://arxiv.org/abs/2605.04785), AGPL-3.0; its files are downloaded, not copied here
- splinter: Supabase, PostgreSQL License
