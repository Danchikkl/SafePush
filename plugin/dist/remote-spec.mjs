export const DEFAULT_HISTORY = 200;
export const MAX_HISTORY = 2000;
const OWNER = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;
const REPO = /^(?!\.{1,2}$)[A-Za-z0-9._-]{1,100}$/;
/** Accepts `github:owner/repo` and `https://github.com/owner/repo[.git][/]` only. */
export function parseRepoSpec(spec) {
    // Forgive common mix-ups: "github:https://github.com/o/r", "github.com/o/r", "www.github.com/o/r".
    spec = spec.trim().replace(/^github:(?=https:\/\/)/i, '').replace(/^(?:www\.)?github\.com\//i, 'https://github.com/');
    const m = /^github:([^/\s]+)\/([^/\s]+)$/.exec(spec)
        ?? /^https:\/\/(?:www\.)?github\.com\/([^/\s?#]+)\/([^/\s?#]+?)(?:\.git)?\/?$/.exec(spec);
    if (!m)
        return null;
    const [owner, repo] = [m[1], m[2].replace(/\.git$/, '')];
    return OWNER.test(owner) && REPO.test(repo) ? { owner, repo } : null;
}
export function isRemoteSpec(arg) {
    return /^github:/.test(arg) || /^(?:https?:\/\/)?(?:www\.)?github\.com\//i.test(arg);
}
