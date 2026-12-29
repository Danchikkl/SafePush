# Test weakening

A common way for a coding agent to "fix" a failing test is to change the test, not the code. The diff
looks like a routine update, and CI goes green. SafePush compares each test file before and after the
change and names the tests that got weaker:

| Change | Example | When it is flagged |
|---|---|---|
| Test newly skipped or focused | `it(...)` → `it.skip(...)`, `@pytest.mark.skip`, `xit`, `t.Skip()` | always |
| Every assertion removed | a test keeps running but no longer checks anything | always |
| Strict assertion made loose | `toEqual(42)` → `toBeTruthy()`, `assert x == 3` → `assert x` | always |
| Expected value changed | `expect(total(100)).toBe(112)` → `toBe(118)` | shown as **worth a look** by `scan --diff` when the same diff also edits non-test code; never blocks or fails |

Why expected values are only a hint: replaying about 6,900 commits from public projects showed that
features change expectations constantly, and tests get deleted or merged during refactors. Flagging
those buried the real signal.

## Right after a failure

The clearest sign is the order: a test fails, and the next thing the agent changes is the test. In Claude Code, SafePush remembers that tests are failing in the session. Until they pass again, it asks before the agent:

- changes or removes an existing check, showing the old and the new one: `"adds tax": expect(total(100)).toBe(112) -> expect(total(100)).toBe(118)`
- deletes a test file, updates snapshots, or changes fixtures
- changes a number or text the tests use, in a helper inside the test folder
- changes the test configuration so that tests are left out (`addopts = -k 'not ...'`, `testPathIgnorePatterns`)
- adds a mock, or changes the page from inside a browser test

It does not matter how the test is changed: the editor, `sed -i`, a Python or Node.js one-liner, or a symlink to the test.

New tests, new checks, renames and all changes to the code are never stopped. While tests pass, changing an expected value is normal work and nothing is asked.

If the tests fail but the command reports success, for example `flutter test | tail` or `npm test || true`, SafePush tells the agent not to report them as passing.

A passing run ends this only if it is a real one: the same command, or a full run of the same test runner in the same folder. If it leaves tests out (`-k 'not ...'`, `--deselect`, `--ignore`), runs fewer tests than the failing run did, or shows more tests as deselected, skipped or `xfailed`, SafePush keeps asking and tells the agent why. Another script that happens to run as many tests does not count: a count tells how many tests ran, not which.

**What it does not catch:** a separate script file that rewrites tests, a value in ordinary app code that a test imports (changing the app is how failures get fixed), and a test that never checked anything. No question from SafePush does not mean the tests are honest.

Thanks to u/Sun77177 on Reddit, who listed ways around the first version and suggested comparing test counts, recognised that a wrapper hides a run, and showed why equal counts prove nothing.

It does not matter what starts the tests. For `scripts/test.sh`, `make check` or `npm run check`, SafePush reads the script (it never runs it) to see which tests it starts, and otherwise looks for a test summary in the output. Reading a log does not count as a run. A script that hides both what it runs and its output is missed.

It needs a Git repository. Turn it off with `"guards": { "tests": false }` in `.safepush.json`.

Only new weakening counts. Existing skips, new test files and conditional skips such as
`pytest.mark.skipif` are ignored.

Where it runs:

- **Claude Code hook:** before an `Edit` or `Write` to a test file (the edit is applied to the file on
  disk so the test can be named), and before `git commit` for the staged changes as a whole.
- **`safepush scan --diff=main`:** your branch compared with `main`, plus the "worth a look" list.
- **`safepush scan github:owner/repo --regressions`:** each commit in recent history.

SafePush asks; it never blocks a test change. It matches text, so it can miss changes or flag ones that
are fine.
