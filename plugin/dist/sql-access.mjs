/**
 * SQL that opens data to people who should not have it: grants, policies whose condition is always
 * true, public storage buckets. Statements are read one by one, so a second open policy in a file
 * that already had one is still new. Shared by the hook, `scan --diff` and `scan`.
 */
const NAME = String.raw `(?:"[^"]+"|[\w$]+)(?:\s*\.\s*(?:"[^"]+"|[\w$]+))?`;
const bare = (name) => name.replace(/["\s]/g, '').toLowerCase().replace(/^public\./, '');
/** Blanks comments and splits into statements, leaving $$ bodies and strings whole. */
export function statements(sql) {
    const out = [];
    let start = 0, i = 0, text = '';
    while (i < sql.length) {
        const rest = sql.startsWith('--', i) ? sql.indexOf('\n', i) : sql.startsWith('/*', i) ? sql.indexOf('*/', i + 2) + 1 : 0;
        if (sql.startsWith('--', i) || sql.startsWith('/*', i)) {
            text += sql.slice(start, i) + ' ';
            i = start = rest <= 0 ? sql.length : rest + (sql.startsWith('/*', i) ? 1 : 0);
            continue;
        }
        const c = sql[i];
        if (c === "'" || c === '"') {
            const end = sql.indexOf(c, i + 1);
            i = end < 0 ? sql.length : end + 1;
            continue;
        }
        const tag = c === '$' ? /^\$\w*\$/.exec(sql.slice(i, i + 60))?.[0] : undefined;
        if (tag) {
            const end = sql.indexOf(tag, i + tag.length);
            i = end < 0 ? sql.length : end + tag.length;
            continue;
        }
        if (c === ';') {
            out.push(text + sql.slice(start, i));
            text = '';
            start = i + 1;
        }
        i++;
    }
    out.push(text + sql.slice(start));
    return out.map(s => s.replace(/\s+/g, ' ').trim()).filter(Boolean);
}
/** The text in the parentheses that follow a keyword. */
export function clause(body, keyword) {
    const m = keyword.exec(body);
    if (!m)
        return null;
    let depth = 1, i = m.index + m[0].length;
    const from = i;
    for (; i < body.length && depth; i++)
        depth += body[i] === '(' ? 1 : body[i] === ')' ? -1 : 0;
    return body.slice(from, i - 1);
}
/** true, (true), 1=1, 'a'='a', id = id, id is not null, … or true: conditions that hold for every row. */
export function alwaysTrue(condition) {
    if (condition === null)
        return false;
    let c = condition.trim().toLowerCase().replace(/::\w+/g, '');
    for (let prev = ''; prev !== c;) {
        prev = c;
        if (/^\((?:[^()]|\([^()]*\))*\)$/.test(c))
            c = c.slice(1, -1).trim();
        c = c.replace(/^select\s+(?=true$)/, '');
    }
    if (/^(?:true|not false|(?:\w+\.)?id is not null)$/.test(c))
        return true;
    const same = /^("?[\w.]+"?|'[^']*')\s*=\s*("?[\w.]+"?|'[^']*')$/.exec(c);
    if (same && same[1].replace(/"/g, '') === same[2].replace(/"/g, ''))
        return true;
    return !/[()]/.test(c) && / or /.test(c) && c.split(/ or /).some(p => alwaysTrue(p));
}
export function readPolicy(s) {
    const m = new RegExp(String.raw `^create policy (?:"[^"]*"|\S+) on (${NAME})(.*)$`, 'i').exec(s);
    if (!m || /\bas restrictive\b/i.test(m[2]))
        return null;
    const head = m[2].split(/\b(?:using|with check)\s*\(/i)[0];
    const command = (/\bfor (all|select|insert|update|delete)\b/i.exec(head)?.[1] ?? 'all').toLowerCase();
    const roles = /\bto (.+)$/i.exec(head)?.[1].toLowerCase() ?? 'public';
    const who = /\b(?:anon|public)\b/.test(roles) ? 'anyone, even without signing in,' : /\bauthenticated\b/.test(roles) ? 'any signed-in user' : null;
    const using = clause(m[2], /\busing\s*\(/i), check = clause(m[2], /\bwith check\s*\(/i);
    return { table: bare(m[1]), command, who, open: command === 'insert' ? alwaysTrue(check) : alwaysTrue(using) };
}
/** Tables whose rows are about people or money. "profiles" is left out: public profiles are common. */
export const PRIVATE = /(?:^|[._])(?:users?|customers?|clients?|patients?|orders?|payments?|invoices?|transactions?|subscriptions?|messages?|chats?|conversations?|sessions?|tokens?|api_?keys?|secrets?|credentials?|addresses|contacts?|leads?|emails?|subscribers?|employees?|salar(?:y|ies)|documents?)$/;
const PUBLIC_FILES = /avatar|image|img|photo|picture|public|asset|logo|thumb|banner|cover|static|media|icon|gallery|blog|product/i;
/** One phrase per statement that opens access; `rls` holds tables known to have Row Level Security on. */
export function opensAccess(sql, rls = new Set()) {
    const all = statements(sql), on = new Set(rls), out = [];
    for (const s of all) {
        const m = new RegExp(String.raw `alter table (?:only )?(?:if exists )?(${NAME}) enable row level security`, 'i').exec(s);
        if (m)
            on.add(bare(m[1]));
    }
    for (const s of all) {
        const policy = readPolicy(s);
        if (policy?.open && policy.who) {
            if (policy.command === 'select') {
                if (PRIVATE.test(policy.table))
                    out.push('adds a policy that lets ' + policy.who + ' read every row of ' + policy.table);
            }
            // insert with check (true) is normal for a public form; `scan` reports it.
            else if (policy.command !== 'insert')
                out.push('adds a policy that lets ' + policy.who + ' change every row of ' + policy.table);
            continue;
        }
        const alter = new RegExp(String.raw `^alter policy (?:"[^"]*"|\S+) on (${NAME})(.*)$`, 'i').exec(s);
        if (alter && alwaysTrue(clause(alter[2], /\busing\s*\(/i))) {
            out.push('changes a policy so that it matches every row of ' + bare(alter[1]));
            continue;
        }
        const grant = new RegExp(String.raw `^grant (.+?) on (?:table )?(all tables in schema ${NAME}|${NAME}(?: ?, ?${NAME})*) to (.+)$`, 'i').exec(s);
        if (grant && /\b(?:all|insert|update|delete|truncate)\b/i.test(grant[1]) && /(?:^|[\s,"])(?:anon|public)\b/i.test(grant[3]) && !/^(?:schema|function|sequence|all (?:functions|sequences|routines))\b/i.test(grant[2])) {
            const every = /^all tables/i.test(grant[2]);
            // Supabase grants everything to anon by default; Row Level Security is what protects a table.
            const open = every ? ['every table of a schema'] : grant[2].split(',').map(bare).filter(t => !on.has(t));
            if (open.length)
                out.push('lets anyone, even without signing in, change ' + open.join(', ') + ' (GRANT to ' + (/\banon\b/i.test(grant[3]) ? 'anon' : 'public') + (every ? '' : ', and no Row Level Security was found') + ')');
            continue;
        }
        if (/^insert into "?storage"?\s*\.\s*"?buckets"?/i.test(s)) {
            const m = /buckets"?\s*\(([^)]*)\)\s*values\s*(.*)$/i.exec(s), at = m ? m[1].split(',').findIndex(c => bare(c) === 'public') : -1;
            if (m && at >= 0)
                for (const row of m[2].matchAll(/\(([^()]*)\)/g)) {
                    const v = row[1].split(/,(?=(?:[^']*'[^']*')*[^']*$)/).map(x => x.trim());
                    if (/^true$/i.test(v[at] ?? '') && !PUBLIC_FILES.test(v[0] ?? ''))
                        out.push('makes the storage bucket ' + (v[0] ?? '') + ' public: anyone with a link can open its files');
                }
        }
        else if (/^update "?storage"?\s*\.\s*"?buckets"? set\b.*\bpublic\s*=\s*true\b/i.test(s) && !PUBLIC_FILES.test(/\bwhere\b(.*)$/i.exec(s)?.[1] ?? ''))
            out.push('makes a storage bucket public: anyone with a link can open its files');
    }
    return [...new Set(out)];
}
/** Tables a migration removes for good: dropped and not created again in the same text. */
export function dropsTables(sql) {
    const all = statements(sql), made = new Set(), gone = [];
    for (const s of all) {
        const m = new RegExp(String.raw `^create (?:unlogged )?table (?:if not exists )?(${NAME})`, 'i').exec(s);
        if (m)
            made.add(bare(m[1]));
    }
    for (const s of all) {
        const m = new RegExp(String.raw `^drop table (?:if exists )?(${NAME}(?: ?, ?${NAME})*)`, 'i').exec(s);
        if (m)
            gone.push(...m[1].split(',').map(bare).filter(t => !made.has(t) && !/^(?:pg_temp\.|te?mp_|_)/.test(t)));
    }
    return gone;
}
