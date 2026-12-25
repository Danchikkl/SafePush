# SafePush v0.1.0 · First prototype benchmark

**The same SafePush build flagged 1,280 of 1,280 synthetic targets in one suite and 450 of 600 in another.** The difference came from the examples. The second suite includes three families missing from the first. This is a regression baseline, not evidence of 100% real-world detection.

## Six scanners, two sets of examples

Each cell counts files with at least one alert of any severity. More target hits and fewer control alerts are desirable. The replay includes 200 additional documentation examples, reported separately because sample strings can warrant review.

| Scanner | Targets / 1,280 | Controls / 1,280 | Replay targets / 600 | Replay controls / 400 | Replay docs / 200 |
| --- | ---: | ---: | ---: | ---: | ---: |
| SafePush 0.1.0 | 1,280 | 0 | 450 | 0 | 200 |
| Gitleaks 8.24.3 | 1,140 | 0 | 544 | 0 | 98 |
| detect-secrets 1.5.0 | 1,151 | 384 | 545 | 100 | 200 |
| TruffleHog 3.88.12 | 255 | 0 | 299 | 0 | 100 |
| Trivy 0.77.0 | 360 | 0 | 350 | 0 | 50 |
| Secretlint 10.2.1 | 128 | 0 | 200 | 0 | 50 |

[File-level results](reference/results.csv) · [Replay](reference/replay.csv) · [Family and split counts](reference/scores.csv) · [Timings](reference/timings.csv)

The primary suite uses 20 families, 16 file extensions and eight variations, with 2,320 distinct byte strings. The generator knew the SafePush rules. Files are correlated and some repeat exactly. The 60/20/20 split separates families within this suite. The held-out portion has only two target families and two control families. No tuning was performed. The replay was added after seeing the primary results.

Labels reflect a policy to flag credential-shaped examples. No working credentials or third-party repositories were tested. Tools differ in scope, file filters and validation requirements. Verification against external providers was disabled. Any unreported file counts as unflagged. These results cannot establish a general ranking.

The [24 source links](sources.csv) provide context, not ground truth. Rows 1–20 correspond to generator families. Rows 21–24 concern hook installation, reliability and noise. A broader search shortlist was not manually validated. This benchmark was generated and run with AI assistance.

## Does a local check actually run?

In [five local clones](reference/clone.csv), the source repository had a pre-commit hook, the clone lacked it, and explicit setup restored it. That is expected for local Git hooks. In [30 commit trials](reference/hook-results.csv), the installed hook stopped all ten attempts with a missing CLI or Node runtime. All five attempts without a hook went through. A missing check and a passed check need different status indicators. See [issue #25](https://github.com/Danchikkl/SafePush/issues/25).

All [30 index, workspace and revision checks](reference/states.csv) matched expectations. Earlier blobs were replayed manually. These tests do not cover native history scanning or live Claude Code sessions.

## Reproduce

Use a full Git checkout containing [the measured commit](https://github.com/Danchikkl/SafePush/commit/1d057680204778a4b31869f70459f398ac0a6e5d). Start in this benchmark directory on Linux with Python 3.12.16, Git 2.56.1 and Node 24.24.0. Install the listed versions of Gitleaks, detect-secrets, TruffleHog and Trivy on PATH. See [archive checksums](binaries.txt). The first command creates an isolated temporary copy so the scanner sees only generated files.

```sh
work=$(python3 prepare.py) && cd "$work" || exit 1
npm ci --ignore-scripts --no-audit --no-fund
export PATH="$PWD/node_modules/.bin:$PATH"
python3 generate.py
sha256sum -c frozen.sha256
python3 run.py
python3 score.py
python3 replay.py
python3 hooks.py
python3 clone.py
python3 states.py
diff reference/results.csv results.csv
diff reference/replay.csv previous/replay.csv
```

The [runner](run.py) rotates five tools through six passes and excludes the warm-up from medians. Secretlint has one completed measurement after an initial stdout parsing failure. Timing includes startup and report output. Some measurements overlapped Git checks. CPU time includes child processes. Maximum RSS is for the largest child. These costs apply to tiny files on one machine.

See the [generator](generate.py) and [replay generator](previous/generate.py) for the exact synthetic inputs. Checksums cover the primary generator, labels, original modules and selected configuration files. No scanner rules were changed for publication.
