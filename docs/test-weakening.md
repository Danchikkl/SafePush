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

Why expected values are only a hint: we replayed the history of 39 public projects and found that
features change expectations constantly, and tests get deleted or merged during refactors. Flagging
those buried the real signal. The three checks above found 2 cases in about 10,000 commits, both
worth a second look.

Only new weakening counts. Existing skips, new test files and conditional skips such as
`pytest.mark.skipif` are ignored.

Where it runs:

- **Claude Code hook:** before an `Edit` or `Write` to a test file (the edit is applied to the file on
  disk so the test can be named), and before `git commit` for the staged changes as a whole.
- **`safepush scan --diff=main`:** your branch compared with `main`, plus the "worth a look" list.
- **`safepush scan github:owner/repo --regressions`:** each commit in recent history.

SafePush asks; it never blocks a test change. It matches text, so it can miss changes or flag ones that
are fine.
