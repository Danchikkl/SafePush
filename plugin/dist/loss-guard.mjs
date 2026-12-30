/**
 * Commands that lose work or data for good: uncommitted changes, remote history, database rows,
 * cloud resources. Asks, never blocks. Git commands ask only when there is something to lose, so
 * `git reset --hard` in a clean repository stays quiet.
 */
import { liveSql } from './equivalents.mjs';
import { gitExec } from './git.mjs';
import { isShellTool, parseCommand } from './shell.mjs';
function status(repo, untracked) {
    if (!repo)
        return [];
    try {
        return String(gitExec(repo, ['status', '--porcelain', untracked ? '-unormal' : '-uno'], { encoding: 'utf8' })).split('\n').filter(Boolean);
    }
    catch {
        return [];
    }
}
const count = (n, what) => n + ' ' + what + (n === 1 ? '' : 's');
function git(c, repo) {
    let i = 0;
    while (c.args[i]?.startsWith('-'))
        i += /^-[Cc]$/.test(c.args[i]) ? 2 : 1;
    const sub = c.args[i], args = c.args.slice(i + 1), has = (re) => args.some(a => re.test(a));
    const whole = args.some(a => /^(?:\.|:\/|\*|\.\/)$/.test(a));
    if (sub === 'reset' && has(/^--hard$/) || sub === 'checkout' && (whole || has(/^(?:-f|--force)$/)) || sub === 'switch' && has(/^(?:-f|--force|--discard-changes)$/)
        || sub === 'restore' && whole && (!has(/^(?:-S|--staged)$/) || has(/^(?:-W|--worktree)$/))) {
        const n = status(repo, false).length;
        return n ? 'throws away uncommitted changes in ' + count(n, 'file') + '. Git cannot bring them back. Safer: git stash first' : null;
    }
    if (sub === 'clean' && has(/^-\w*f|^--force$/) && !has(/^-\w*n|^--dry-run$/)) {
        if (has(/^-\w*[xX]/))
            return 'deletes files that Git ignores, which can include .env and local databases. Safer: git clean -n shows the list first';
        const n = status(repo, true).filter(l => l.startsWith('??')).length;
        return n ? 'deletes ' + count(n, 'untracked item') + ' that Git never saved. Safer: git clean -n shows the list first' : null;
    }
    if (sub === 'stash' && /^(?:drop|clear)$/.test(args[0] ?? ''))
        return 'deletes stashed work';
    if (sub === 'push') {
        const refs = args.filter(a => !a.startsWith('-')).slice(1);
        if (has(/^(?:-\w*f\w*|--force|--mirror)$/) || refs.some(r => r.startsWith('+')))
            return 'overwrites the remote branch, including commits others pushed. Safer: --force-with-lease';
        if (has(/^(?:-d|--delete)$/) || refs.some(r => r.startsWith(':')))
            return 'deletes a branch or tag on the remote';
    }
    return null;
}
/** SQL that removes tables or every row. A WHERE makes a delete or update deliberate enough. */
export function losesRows(sql) {
    const text = sql.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/--[^\n]*/g, ' ');
    for (const s of text.split(';')) {
        if (/\bdrop\s+(?:table|schema|database)\b(?!\s+(?:if\s+exists\s+)?(?:pg_temp\.|te?mp_))/i.test(s))
            return 'drops a table, schema or database';
        if (/^\s*truncate\b/i.test(s))
            return 'deletes every row of a table';
        if (/\balter\s+table\b[^;]*\bdrop\s+column\b/i.test(s))
            return 'drops a column with its data';
        if (/^\s*delete\s+from\b/i.test(s) && !/\bwhere\b/i.test(s))
            return 'deletes every row of a table (no WHERE)';
        if (/^\s*update\s+\S+\s+set\b/i.test(s) && !/\bwhere\b/i.test(s))
            return 'changes every row of a table (no WHERE)';
    }
    return null;
}
function other(c) {
    const all = [c.name, ...c.args].join(' ').replace(/^(?:npx|pnpx|bunx|pnpm exec|yarn)\s+(?:-\S+\s+)*/, '');
    if (/^supabase\b.*\bdb reset\b.*--(?:linked|db-url)/.test(all))
        return 'resets a remote database';
    if (/^prisma\b.*\bmigrate reset\b.*(?:-f\b|--force)|^prisma\b.*\bdb push\b.*--(?:force-reset|accept-data-loss)/.test(all))
        return 'resets the database behind DATABASE_URL';
    if (/^dropdb\b|^heroku pg:reset\b|^firebase firestore:delete\b/.test(all))
        return 'deletes a database';
    if (/^(?:terraform|tofu|pulumi)\b.*\bdestroy\b|^(?:terraform|tofu)\b.*\bapply\b.*-destroy/.test(all))
        return 'destroys cloud infrastructure';
    if (/^kubectl\b.*?\sdelete\s+(?:-\S+\s+)*(?:ns|namespaces?|pvc|pv|persistentvolume(?:claim)?s?|crds?|customresourcedefinitions?|all)(?:\s|\/|$)/.test(all))
        return 'deletes cluster resources with their data';
    if (/^docker(?:-compose| compose)\b.*\bdown\b.*(?:\s-\w*v\w*\b|--volumes)|^docker volume (?:rm|prune)\b|^docker system prune\b.*--volumes/.test(all))
        return 'deletes Docker volumes, where local databases live';
    if (/^aws s3 (?:rm\b.*--recursive|rb\b.*--force)|^gsutil\b.*\brm\b.*\s-r|^gcloud storage rm\b.*(?:-r\b|--recursive)|^rclone (?:purge|delete)\b/.test(all))
        return 'deletes files in cloud storage';
    if (/^gh repo delete\b/.test(all))
        return 'deletes a GitHub repository';
    return null;
}
export function lossGuard(tool, input, repo) {
    let what = null;
    if (isShellTool(tool) && typeof input.command === 'string') {
        for (const c of parseCommand(tool, input.command) ?? [])
            what ??= c.name === 'git' ? git(c, repo) : other(c);
    }
    const sql = what ? null : liveSql(tool, input);
    if (sql) {
        const lost = losesRows(sql);
        what = lost && lost + ' in a live database';
    }
    return what ? { decision: 'ask', reason: 'SafePush: this ' + what + '.\nApprove only if you want that and nothing in it is still needed.' } : null;
}
