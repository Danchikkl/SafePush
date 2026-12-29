/**
 * Test weakening: an agent "fixes" a failing test by changing the test instead of the code.
 *
 * Compares a test file before and after a change and names the tests that got weaker:
 *   - newly skipped or focused (.skip / .only / xit / pytest skip), named
 *   - every assertion removed from a test that still exists
 *   - a strict matcher replaced by a loose one (toEqual(…) -> toBeTruthy())
 * Those are "weaker". Changed expected values (expect(total).toBe(5) -> toBe(7)) in the same change
 * as the code they test are only "worth a look": replaying real projects showed that features change
 * expectations all the time, so treating it as weakening would bury the real signal.
 * Textual and deterministic, a reason to look, not a verdict. Existing skips and assertions never count.
 */
export const TEST_FILE = /(?:^|[\\/])(?:tests?|__tests__|spec|specs|e2e)[\\/]|\.(?:test|spec)\.[cm]?[jt]sx?$|(?:^|[\\/])test_[^\\/]*\.py$|_test\.(?:py|go)$/i;
const TEST_DECL = /\b(?:it|test|describe|context)(?:\.(?:skip|only|todo|fixme|fails|failing|each\([^)]*\)))?\s*\(\s*(['"`])((?:\\.|(?!\1).)*)\1|\bx(?:it|test|describe)\s*\(\s*(['"`])((?:\\.|(?!\3).)*)\3|^\s*(?:async\s+)?def\s+(test_\w+)|^\s*func\s+(Test\w+)/;
const SKIP = /\b(?:it|test|describe)\.(?:skip|only|fixme|fails|failing)\s*\(|\bx(?:it|describe|test)\s*\(|@pytest\.mark\.(?:skip(?!if)|xfail\b)|\bpytest\.(?:skip|xfail)\s*\(|\bt\.Skip(?:Now)?\s*\(|@unittest\.(?:skip|expectedFailure)|@Disabled\b|\b(?:it|test)\.todo\s*\(/;
const ASSERT = /\bexpect\s*\(|\bassert\w*(?:\.\w+)*\s*[(\s]|\bself\.assert\w+\s*\(|\bt\.(?:Error|Fatal)f?\s*\(|\brequire\.\w+\s*\(|\bshould\.\w+/;
const LOOSE = /\.(?:toBeTruthy|toBeDefined|toBeFalsy|not\.toBeNull|not\.toBeUndefined|toBeInstanceOf|toHaveBeenCalled)\s*\(\s*\)|\bassert\s+\w[\w.]*\s*$|\bassert(?:IsNotNone|True)\s*\(\s*[\w.]+\s*\)|\.toBeGreaterThan(?:OrEqual)?\s*\(\s*0\s*\)|\bassert(?:\.ok)?\s*\(\s*[\w.]+(?:\([^()]*\))?\s*\)/;
const STRICT = /\bassert\.(?:strict\.)?(?:strictEqual|equal|deepEqual|deepStrictEqual|match|throws|rejects|notEqual|notStrictEqual)\s*\(|\.(?:toBe|toEqual|toStrictEqual|toMatchObject|toHaveLength|toContain|toThrow|toMatch|toHaveBeenCalledWith|toHaveBeenCalledTimes)\s*\(\s*[^)\s]|\bassert(?:Equal|Equals|In|Raises|Is)\s*\(|\bassert\b[^\n]*(?:==|!=|\bin\b|\bis\b)/;
/** Splits a test file into tests by their declarations; lines before the first test belong to "". */
function parse(text) {
    const tests = new Map();
    let current = { name: '', asserts: [], skipped: false };
    tests.set('', current);
    let pendingSkip = false;
    for (const raw of text.split('\n')) {
        const line = raw.replace(/^\s*(?:\/\/|#).*$/, '');
        if (/@pytest\.mark\.(?:skip(?!if)|xfail\b)|@unittest\.(?:skip|expectedFailure)|@Disabled\b/.test(line)) {
            pendingSkip = true;
            continue;
        }
        const decl = TEST_DECL.exec(line);
        if (decl) {
            const name = decl[2] ?? decl[4] ?? decl[5] ?? decl[6] ?? '';
            let unique = name, n = 2;
            while (tests.has(unique))
                unique = name + ' #' + n++;
            // A describe block is a group: it can be skipped, but its assertions belong to its tests.
            const group = /\b(?:x?describe|context)\b/.test(line.slice(0, decl.index + 12));
            const entry = { name: unique, asserts: [], skipped: pendingSkip || SKIP.test(line), group };
            tests.set(unique, entry);
            if (!group)
                current = entry;
            pendingSkip = false;
        }
        else if (/\bpytest\.(?:skip|xfail)\s*\(|\bt\.Skip(?:Now)?\s*\(/.test(line)) {
            current.skipped = true;
        }
        if (ASSERT.test(line) && !/^\s*(?:import|from|export)\b|\brequire\s*\(\s*['"]/.test(line))
            current.asserts.push(line.trim());
    }
    return tests;
}
const quote = (name) => name ? '"' + (name.length > 60 ? name.slice(0, 57) + '…' : name) + '"' : 'a test';
const subject = (a) => /\bexpect\s*\(([^)]*)\)/.exec(a)?.[1]?.trim() ?? /\bassert\w*\s*\(\s*([^,]+),/.exec(a)?.[1]?.trim() ?? /\bassert\s+(.+?)\s*(?:==|!=)/.exec(a)?.[1]?.trim();
/** How a test file got weaker. `withCodeChange`: the same change set also edits non-test code. */
export function testWeakening(before, after, withCodeChange = false) {
    return reviewTests(before, after, withCodeChange).weaker;
}
export function reviewTests(before, after, withCodeChange = false) {
    const review = [];
    if (!before)
        return { weaker: [], review }; // a new test file: nothing was weakened
    const old = parse(before), now = parse(after);
    const out = [];
    for (const [name, t] of now) {
        const was = old.get(name);
        if (!was)
            continue; // new or renamed test
        if (t.skipped && !was.skipped) {
            out.push('skips test ' + quote(name));
            continue;
        }
        if (!name || t.group || was.group)
            continue;
        const looser = t.asserts.filter(a => LOOSE.test(a)).length > was.asserts.filter(a => LOOSE.test(a)).length
            && t.asserts.filter(a => STRICT.test(a)).length < was.asserts.filter(a => STRICT.test(a)).length;
        if (looser)
            out.push('replaces a strict assertion with a loose one in ' + quote(name));
        else if (was.asserts.length && !t.asserts.length)
            out.push('removes every assertion from ' + quote(name) + ', so it can no longer fail');
        else if (withCodeChange) {
            const oldBySubject = new Map(was.asserts.map(a => [subject(a), a]));
            const changed = t.asserts.some(a => { const s = subject(a); const prev = s ? oldBySubject.get(s) : undefined; return prev !== undefined && prev !== a && !t.asserts.includes(prev); });
            if (changed)
                review.push('changes an expected value in ' + quote(name) + ' in the same change as the code it tests');
        }
    }
    return { weaker: out, review };
}
/** Existing checks that were changed or removed, described for a person. New tests and new checks do not count. */
export function changedChecks(before, after) {
    const old = parse(before), now = parse(after), out = [];
    const everywhere = new Set([...now.values()].flatMap(t => t.asserts));
    for (const [name, was] of old) {
        const gone = was.asserts.filter(a => !everywhere.has(a));
        if (!gone.length)
            continue;
        const t = now.get(name);
        const added = t?.asserts.filter(a => !was.asserts.includes(a)) ?? [];
        out.push(!t ? 'It removes the test ' + quote(name) + '.' : added.length ? quote(name) + ': ' + gone[0] + ' -> ' + added[0] : quote(name) + ' no longer checks: ' + gone[0]);
    }
    return out;
}
