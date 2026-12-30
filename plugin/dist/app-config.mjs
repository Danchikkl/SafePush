/**
 * App configuration checks: the places where AI-built SaaS apps most often leave data open.
 *
 *   SUPABASE_RLS_DISABLED     a table in an exposed schema of a Supabase project has no
 *                             Row Level Security in the migrations (or it is disabled)
 *   SUPABASE_POLICY_OPEN      a write policy that allows every row: using (true) / with check (true)
 *   FIREBASE_RULES_OPEN       Firestore/Storage/Realtime Database rules open to everyone
 *   STRIPE_WEBHOOK_UNVERIFIED a Stripe webhook handler that never verifies the signature
 *   PROTECTION_DISABLED       TLS verification off, CORS * with credentials, debug in production
 *   SECRET_IN_LOG             a secret-named environment variable written to a log
 *
 * Deterministic, local and textual, like every SafePush rule: a finding is a pointer to check,
 * not proof. SQL is not executed or fully parsed; migrations are read as text in file order.
 */
import { basename } from 'node:path';
import { alwaysTrue, clause, opensAccess, PRIVATE } from './sql-access.mjs';
import { finding } from './rules.mjs';
/* ------------------------------------------------------------------ helpers */
/** Replaces SQL comments with spaces so offsets and line numbers stay valid. */
function blankSqlComments(sql) {
    return sql.replace(/--[^\n]*/g, m => ' '.repeat(m.length))
        .replace(/\/\*[\s\S]*?\*\//g, m => m.replace(/[^\n]/g, ' '));
}
const lineAt = (text, offset) => text.slice(0, offset).split('\n').length;
const IDENT = String.raw `(?:"[^"]+"|[A-Za-z_][\w$]*)`;
const QNAME = String.raw `${IDENT}(?:\s*\.\s*${IDENT})?`;
/** "Public"."Todos" -> public.todos; todos -> public.todos */
function tableKey(raw) {
    const parts = raw.split(/\s*\.\s*/).map(p => (p.startsWith('"') ? p.slice(1, -1) : p.toLowerCase()));
    return (parts.length === 2 ? parts[0] : 'public') + '.' + parts[parts.length - 1];
}
/**
 * Schemas the Supabase Data API serves. By default only `public` (and `graphql_public`); a
 * project can add more in supabase/config.toml: [api] schemas = ["public", "api"].
 */
export function exposedSchemas(configToml) {
    const api = /^\s*\[api\]([\s\S]*?)(?=^\s*\[|(?![\s\S]))/m.exec(configToml ?? '');
    const list = api && /^\s*schemas\s*=\s*\[([^\]]*)\]/m.exec(api[1]);
    const names = list ? [...list[1].matchAll(/["']([^"']+)["']/g)].map(m => m[1].toLowerCase()) : ['public', 'graphql_public'];
    return new Set(names);
}
/** The $tag$ … $tag$ body (DO block or function) around an offset, or a window if none. */
function enclosingDollarBlock(sql, at) {
    let start = -1, tag = '';
    for (const m of sql.slice(0, at).matchAll(/(\$[A-Za-z_]*\$)/g)) {
        start = m.index ?? 0;
        tag = m[1];
    }
    if (start < 0)
        return sql.slice(Math.max(0, at - 4000), at + 4000);
    // The opening tag is the last odd occurrence before `at`: count occurrences of this tag.
    const before = sql.slice(0, at).split(tag).length - 1;
    if (before % 2 === 0)
        return sql.slice(Math.max(0, at - 4000), at + 4000);
    const open = sql.lastIndexOf(tag, at);
    const close = sql.indexOf(tag, at);
    return sql.slice(open, close < 0 ? sql.length : close + tag.length);
}
/* ------------------------------------------------------------------ Supabase */
export function usesSupabase(paths, packageJson) {
    return paths.some(p => /(?:^|\/)supabase\/(?:config\.toml|migrations\/|schema\.sql|seed\.sql)/i.test(p))
        || /["']@supabase\/(?:supabase-js|ssr|auth-helpers[\w-]*)["']/.test(packageJson ?? '');
}
/**
 * Reads every SQL file of a Supabase project in path order (migrations are timestamped) and
 * reports exposed tables left without Row Level Security, explicit disables, and write policies
 * that allow every row. Tables later dropped, or with anon access revoked, are skipped.
 */
export function scanSupabaseSql(files, exposed = exposedSchemas()) {
    const tables = new Map();
    const revoked = new Set();
    const revokedFunctions = new Set();
    const views = [];
    const invokerViews = new Set();
    const functions = [];
    const findings = [];
    // Test, fixture and example SQL is not the app's schema.
    const sqlFiles = files.filter(f => /\.sql$/i.test(f.path) && !/(?:^|\/)(?:tests?|__tests__|spec|specs|fixtures?|examples?|samples?|docs?)\//i.test(f.path))
        .sort((a, b) => a.path.localeCompare(b.path));
    for (const { path, text } of sqlFiles) {
        const sql = blankSqlComments(text);
        const create = new RegExp(String.raw `\bcreate\s+(?:or\s+replace\s+)?(?:(temp|temporary|unlogged)\s+)?table\s+(?:if\s+not\s+exists\s+)?(${QNAME})(?![\w$"]|\s*\.)(\s+partition\s+of)?`, 'gi'); // `public.%I` (dynamic) is skipped
        for (const m of sql.matchAll(create)) {
            if (m[1] && /temp/i.test(m[1]))
                continue;
            if (m[3])
                continue; // partitions follow their parent's RLS
            const key = tableKey(m[2]);
            if (!exposed.has(key.split('.')[0]))
                continue; // not reachable through the Data API
            if (!tables.has(key))
                tables.set(key, { path, line: lineAt(text, m.index ?? 0), enabled: false });
        }
        const alter = new RegExp(String.raw `\balter\s+table\s+(?:only\s+)?(?:if\s+exists\s+)?(${QNAME})\s+(enable|disable)\s+row\s+level\s+security`, 'gi');
        for (const m of sql.matchAll(alter)) {
            const key = tableKey(m[1]);
            const t = tables.get(key) ?? { path, line: lineAt(text, m.index ?? 0), enabled: false };
            if (/enable/i.test(m[2])) {
                t.enabled = true;
                t.disabledAt = undefined;
            }
            else {
                t.enabled = false;
                t.disabledAt = { path, line: lineAt(text, m.index ?? 0) };
            }
            tables.set(key, t);
        }
        // RLS enabled in a loop: execute format('alter table public.%I enable row level security', t).
        // Look at the surrounding $$ … $$ block: a loop over pg_tables / information_schema covers every
        // table known so far in that schema; otherwise the quoted names in the block are the targets.
        for (const m of sql.matchAll(/\bexecute\s+(?:format\s*\(\s*)?'[^']*enable\s+row\s+level\s+security/gi)) {
            const block = enclosingDollarBlock(sql, m.index ?? 0);
            const schema = (/'(\w+)\.%I/i.exec(m[0]) ?? /schemaname\s*=\s*'(\w+)'/i.exec(block) ?? /table_schema\s*=\s*'(\w+)'/i.exec(block))?.[1]?.toLowerCase() ?? 'public';
            // A loop driven by a catalog query covers tables we cannot list: assume all of them, so
            // SafePush stays quiet rather than report a table that is in fact protected.
            if (/\bpg_tables\b|\bpg_class\b|information_schema\.(?:tables|columns)|\bpg_catalog\./i.test(block)) {
                for (const [key, t] of tables)
                    if (key.startsWith(schema + '.')) {
                        t.enabled = true;
                        t.disabledAt = undefined;
                    }
            }
            else {
                // Remember names even if the table is created in a later file: migration file names do
                // not always sort in the order they were applied.
                for (const q of block.matchAll(/'([a-z_][a-z0-9_]*)'/gi)) {
                    const key = schema + '.' + q[1].toLowerCase();
                    const t = tables.get(key);
                    if (t) {
                        t.enabled = true;
                        t.disabledAt = undefined;
                    }
                    else
                        tables.set(key, { path, line: 0, enabled: true });
                }
            }
        }
        const drop = new RegExp(String.raw `\bdrop\s+table\s+(?:if\s+exists\s+)?(${QNAME}(?:\s*,\s*${QNAME})*)`, 'gi');
        for (const m of sql.matchAll(drop))
            for (const name of m[1].split(/\s*,\s*/))
                tables.delete(tableKey(name));
        const revoke = new RegExp(String.raw `\brevoke\s+[\s\S]*?\bon\s+(?:table\s+)?(${QNAME}(?:\s*,\s*${QNAME})*)\s+from\s+([^;]*)`, 'gi');
        for (const m of sql.matchAll(revoke)) {
            if (/\b(?:anon|public)\b/i.test(m[2]))
                for (const name of m[1].split(/\s*,\s*/))
                    revoked.add(tableKey(name));
        }
        // Functions: SECURITY DEFINER runs as the owner and ignores RLS. In an exposed schema every
        // function is callable through /rest/v1/rpc unless EXECUTE is revoked from anon/public.
        const fn = new RegExp(String.raw `\bcreate\s+(?:or\s+replace\s+)?function\s+(${QNAME})\s*\(`, 'gi');
        for (const m of sql.matchAll(fn)) {
            const key = tableKey(m[1]);
            if (!exposed.has(key.split('.')[0]))
                continue;
            const after = sql.slice(m.index ?? 0);
            const tag = /\bas\s+(\$[A-Za-z_]*\$)/i.exec(after);
            const bodyStart = tag ? (tag.index + tag[0].length) : -1;
            const bodyEnd = tag ? after.indexOf(tag[1], bodyStart) : -1;
            const tail = bodyEnd >= 0 ? after.slice(bodyEnd + (tag?.[1].length ?? 0)).split(';')[0] : '';
            const head = tag ? after.slice(0, tag.index) : after.split(';')[0];
            const attrs = head + ' ' + tail;
            if (!/\bsecurity\s+definer\b/i.test(attrs))
                continue;
            if (/\breturns\s+(?:event_)?trigger\b/i.test(head))
                continue; // trigger functions cannot be called via RPC
            const body = bodyEnd >= 0 ? after.slice(bodyStart, bodyEnd) : '';
            functions.push({ key, path, line: lineAt(text, m.index ?? 0),
                writes: /\b(?:insert\s+into|update\s+[\w."]+\s+set|delete\s+from|truncate)\b/i.test(body),
                checksAuth: /\bauth\.(?:uid|role|jwt)\s*\(|\bcurrent_user\b|\bsession_user\b|\bis_admin\s*\(/i.test(body),
                searchPath: /\bset\s+search_path\b/i.test(attrs) });
        }
        for (const m of sql.matchAll(new RegExp(String.raw `\brevoke\s+(?:all|execute)[\s\S]*?\bon\s+function\s+(${QNAME})[^;]*?\bfrom\s+([^;]*)`, 'gi'))) {
            if (/\b(?:anon|public)\b/i.test(m[2]))
                revokedFunctions.add(tableKey(m[1]));
        }
        // Views run with the owner's rights unless security_invoker is on, so they skip RLS.
        const view = new RegExp(String.raw `\bcreate\s+(?:or\s+replace\s+)?view\s+(${QNAME})(?![\w$"]|\s*\.)([^;]*?)\bas\b([^;]*)`, 'gi');
        for (const m of sql.matchAll(view)) {
            const key = tableKey(m[1]);
            if (!exposed.has(key.split('.')[0]))
                continue;
            views.push({ key, path, line: lineAt(text, m.index ?? 0),
                invoker: /security_invoker\s*=\s*(?:true|on|'?1'?)/i.test(m[2]),
                sources: [...m[3].matchAll(new RegExp(String.raw `\b(?:from|join)\s+(${QNAME})`, 'gi'))].map(x => tableKey(x[1])) });
        }
        for (const m of sql.matchAll(new RegExp(String.raw `\balter\s+view\s+(${QNAME})\s+set\s*\(\s*security_invoker\s*=\s*(?:true|on)`, 'gi')))
            invokerViews.add(tableKey(m[1]));
        // Policies that trust user_metadata: users can set it themselves with supabase.auth.updateUser().
        for (const m of sql.matchAll(new RegExp(String.raw `\bcreate\s+policy\s+("[^"]*"|\S+)\s+on\s+(${QNAME})([^;]*?(?:user_metadata|raw_user_meta_data)[^;]*);`, 'gi'))) {
            findings.push(finding('SUPABASE_POLICY_USER_METADATA', 'high', path, lineAt(text, m.index ?? 0), 'Policy ' + m[1] + ' on ' + tableKey(m[2]) + ' trusts user_metadata', 'Every signed-in user can change their own user_metadata from the browser (supabase.auth.updateUser). A policy that checks it, for example for an "admin" role, lets anyone give themselves that access.', 'Use app_metadata (only the server can set it) or a roles table that users cannot write to.'));
        }
        // Write policies that allow every row to anyone who can reach the API.
        const policy = new RegExp(String.raw `\bcreate\s+policy\s+("[^"]*"|\S+)\s+on\s+(${QNAME})([^;]*);`, 'gi');
        for (const m of sql.matchAll(policy)) {
            const body = m[3];
            const command = (/\bfor\s+(all|select|insert|update|delete)\b/i.exec(body)?.[1] ?? 'all').toLowerCase();
            const toClause = /\bto\s+([\w\s,"]+?)(?=\s+(?:using|with)\b|\s*$)/i.exec(body)?.[1]?.toLowerCase();
            const roles = toClause ?? 'public'; // no TO clause means PUBLIC: every role, anonymous included
            const usingTrue = alwaysTrue(clause(body, /\busing\s*\(/i));
            const checkTrue = alwaysTrue(clause(body, /\bwith\s+check\s*\(/i));
            if (command === 'select') { // public read is often intended (blog posts, products), but not for people and money
                const name = tableKey(m[2]).replace(/^public\./, '');
                if (usingTrue && PRIVATE.test(name) && /\b(?:anon|public)\b/.test(roles))
                    findings.push(finding('SUPABASE_POLICY_OPEN', 'high', path, lineAt(text, m.index ?? 0), 'Supabase policy lets anyone, without signing in, read every row of ' + tableKey(m[2]), 'The anon key ships in the frontend, so anyone can download the whole table. The table name suggests personal or payment data.', 'Limit it to the owner, e.g. using (auth.uid() = user_id). If some columns are meant to be public, put them in a separate table or view.'));
                continue;
            }
            if (command === 'insert' ? !checkTrue : !usingTrue)
                continue; // a restrictive USING still limits the rows
            if (/\bservice_role\b/.test(roles) && !/\b(?:anon|authenticated|public)\b/.test(roles))
                continue;
            const table = tableKey(m[2]);
            const anonymous = /\b(?:anon|public)\b/.test(roles);
            const verb = command === 'all' ? 'read and change' : command;
            const line = lineAt(text, m.index ?? 0);
            // The classic AI mistake: a policy "for the service role" without TO service_role. The service
            // role bypasses RLS anyway, so the only effect of such a policy is opening the table to everyone.
            if (!toClause && /service|system|backend|server|admin|internal/i.test(m[1])) {
                findings.push(finding('SUPABASE_POLICY_OPEN', 'high', path, line, 'Policy ' + m[1] + ' on ' + table + ' is meant for the service role but applies to everyone', 'It has no "TO service_role", so it applies to PUBLIC, including anonymous visitors. The service role bypasses Row Level Security anyway, so this policy does nothing for the server; its only effect is letting anyone with the public anon key ' + verb + ' every row.', 'Delete the policy (the service role does not need one), or add TO service_role.'));
                continue;
            }
            const insertOnly = command === 'insert';
            findings.push(finding('SUPABASE_POLICY_OPEN', insertOnly || !anonymous ? 'medium' : 'high', path, line, insertOnly
                ? 'Supabase policy lets ' + (anonymous ? 'anyone' : 'any signed-in user') + ' insert any row into ' + table
                : 'Supabase policy lets ' + (anonymous ? 'anyone, without signing in,' : 'any signed-in user') + ' ' + verb + ' every row of ' + table, insertOnly
                ? 'with check (true) accepts every new row. Fine for a public contact form, risky anywhere else.'
                : anonymous
                    ? 'using (true) for the anonymous role means anyone with the public anon key, which ships in the frontend, can ' + verb + ' every row.'
                    : 'using (true) matches every row. Intended in internal team tools where all users share the data; a leak in apps where users must only see their own rows.', 'Restrict the policy to the owner, e.g. using (auth.uid() = user_id), and keep writes on the server for anything sensitive.'));
        }
    }
    // A private bucket made public. Buckets named for images and other public files are skipped.
    for (const { path, text } of sqlFiles)
        for (const what of opensAccess(text))
            if (/bucket/.test(what)) {
                findings.push(finding('SUPABASE_BUCKET_PUBLIC', 'medium', path, lineAt(text, Math.max(0, text.search(/storage"?\s*\.\s*"?buckets/i))), 'This migration ' + what, 'Files in a public bucket are served without any policy check.', 'Keep the bucket private and hand out short-lived links with createSignedUrl(), unless every file in it is meant for everyone.'));
            }
    for (const f of functions) {
        if (revokedFunctions.has(f.key))
            continue;
        const high = f.writes && !f.checksAuth;
        findings.push(finding('SUPABASE_DEFINER_EXPOSED', high ? 'high' : 'medium', f.path, f.line, 'SECURITY DEFINER function ' + f.key + ' can be called by anyone' + (high ? ' and changes data without checking who calls it' : ''), 'It runs with the owner\'s rights, so Row Level Security does not apply, and in an exposed schema anyone with the anon key can call it through /rest/v1/rpc.' + (f.searchPath ? '' : ' It also has no fixed search_path.'), 'Revoke it from the public: revoke execute on function ' + f.key + ' from public, anon; or check auth.uid() inside, or move it to a non-exposed schema. Add set search_path = \'\' to the function.'));
    }
    for (const v of views) {
        if (v.invoker || invokerViews.has(v.key) || revoked.has(v.key))
            continue;
        const protectedSources = v.sources.filter(src => tables.get(src)?.enabled);
        findings.push(finding('SUPABASE_VIEW_BYPASSES_RLS', protectedSources.length ? 'high' : 'medium', v.path, v.line, 'View ' + v.key + ' bypasses Row Level Security' + (protectedSources.length ? ' of ' + protectedSources.slice(0, 2).join(', ') : ''), 'Views run with their owner\'s rights unless security_invoker is on, so anyone who can read the view through the API sees rows that RLS would hide.', 'Create it with (security_invoker = true), or: alter view ' + v.key + ' set (security_invoker = true);'));
    }
    for (const [key, t] of tables) {
        if (t.enabled || revoked.has(key))
            continue;
        const where = t.disabledAt ?? t;
        findings.push(finding('SUPABASE_RLS_DISABLED', 'high', where.path, where.line, (t.disabledAt ? 'Row Level Security is explicitly disabled on ' : 'No Row Level Security on ') + key + ' in the Supabase migrations', 'In a Supabase project, tables in the public schema are reachable through the auto-generated API with the public anon key that ships in your frontend. Without RLS, anyone can read and change every row.', 'Run: alter table ' + key + ' enable row level security; then add policies for what users may do. Check Supabase Dashboard > Advisors > Security, which reports the same issue.'));
    }
    return findings;
}
/* ------------------------------------------------------------------ Firebase */
export function scanFirebaseRules(path, text) {
    const name = basename(path).toLowerCase();
    const findings = [];
    if (/\.rules$/.test(name) || /^(?:firestore|storage)\.rules/.test(name)) {
        if (!/\bservice\s+(?:cloud\.firestore|firebase\.storage)\b/.test(text))
            return findings;
        const wildcard = /match\s+\/\{(?:document|allPaths|path|doc)=\*\*\}/.test(text);
        text.split(/\r?\n/).forEach((line, i) => {
            const m = /\ballow\s+([a-z,\s]+?)\s*(?::\s*if\s+(true|request\.time\s*<\s*timestamp\.date\([^)]*\)))?\s*;/.exec(line);
            if (!m)
                return;
            const open = m[2] === undefined || m[2] === 'true';
            const testMode = m[2] !== undefined && m[2] !== 'true';
            if (!open && !testMode)
                return;
            const writes = /\b(?:write|create|update|delete)\b/.test(m[1]);
            if (!writes && !wildcard && !testMode)
                return; // public read of one collection is often intended
            findings.push(finding('FIREBASE_RULES_OPEN', testMode ? 'medium' : 'high', path, i + 1, testMode ? 'Firebase rules are still in test mode (open to everyone until a date)'
                : 'Firebase rules let anyone ' + (writes ? 'write' : 'read everything'), testMode ? 'Test-mode rules give everyone full access until the date, then lock everyone out, including your app.'
                : 'Anyone with your project ID, which is public in the app, can ' + (writes ? 'change or delete data' : 'download the whole database') + '.', 'Require authentication and ownership, e.g. allow read, write: if request.auth != null && request.auth.uid == userId;'));
        });
    }
    if (/database\.rules\.json$/.test(name) || /^database\.rules\.json$/.test(name)) {
        text.split(/\r?\n/).forEach((line, i) => {
            const m = /"\.(read|write)"\s*:\s*(?:true|"true")/.exec(line);
            if (m)
                findings.push(finding('FIREBASE_RULES_OPEN', m[1] === 'write' ? 'high' : 'medium', path, i + 1, 'Realtime Database rule ".' + m[1] + '": true', 'This path and everything under it can be ' + (m[1] === 'write' ? 'changed' : 'read') + ' by anyone.', 'Use conditions such as "auth != null && auth.uid === $uid" instead of true.'));
        });
    }
    return findings;
}
/* ------------------------------------------------------------------ Stripe */
const stripeEvent = /['"`](?:checkout\.session\.completed|customer\.subscription\.(?:created|updated|deleted)|invoice\.(?:paid|payment_succeeded|payment_failed)|payment_intent\.(?:succeeded|payment_failed)|charge\.(?:succeeded|refunded))['"`]/;
const stripeVerify = /construct_?event(?:Async)?|verifyHeader|verify_header|Webhook\.verify|ConstructEvent/i;
const codeFile = /\.(?:[cm]?[jt]sx?|py|rb|go|php|java|kt|cs|rs)$/i;
export function scanStripeWebhook(path, text) {
    if (!codeFile.test(path) || !/stripe/i.test(text))
        return [];
    const m = stripeEvent.exec(text);
    if (!m || stripeVerify.test(text))
        return [];
    return [finding('STRIPE_WEBHOOK_UNVERIFIED', 'medium', path, lineAt(text, m.index), 'Stripe webhook handler without signature verification', 'This file reacts to Stripe events but never calls constructEvent. Anyone who finds the URL can send a fake "payment succeeded" event and unlock paid features for free.', 'Verify every event: stripe.webhooks.constructEvent(rawBody, req.headers["stripe-signature"], process.env.STRIPE_WEBHOOK_SECRET). If verification happens in middleware elsewhere, this is a false positive.')];
}
/* ------------------------------------------------------------------ disabled protections, secrets in logs */
const tlsOff = [
    [/\brejectUnauthorized\s*:\s*false\b/, 'rejectUnauthorized: false'],
    [/\bNODE_TLS_REJECT_UNAUTHORIZED\s*[=:]\s*['"]?0\b/, 'NODE_TLS_REJECT_UNAUTHORIZED=0'],
    [/\bverify\s*=\s*False\b/, 'verify=False'],
    [/\bInsecureSkipVerify\s*:\s*true\b/, 'InsecureSkipVerify: true'],
    [/\bssl\._create_unverified_context\b/, 'ssl._create_unverified_context'],
    [/CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)\b/, 'CURLOPT_SSL_VERIFYPEER off'],
];
const secretEnvRef = String.raw `(?:process\.env\.|import\.meta\.env\.|os\.environ\[?\.?(?:get\()?['"]?|os\.getenv\(['"]|ENV\[['"])[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE|API_KEY|ACCESS_KEY|SERVICE_ROLE)[A-Z0-9_]*`;
// Logging whether a secret is set (Boolean(…), !!…, typeof …, … ? 'set' : …) is the safe pattern.
function loggedValue(line) {
    for (const m of line.matchAll(new RegExp(secretEnvRef, 'g'))) {
        const before = line.slice(0, m.index);
        const after = line.slice((m.index ?? 0) + m[0].length);
        if (/(?:Boolean\(\s*|!!\s*|typeof\s+|bool\(\s*)$/.test(before))
            continue;
        if (/^\s*(?:\?|!==?|===?|\.length\b|\bis\s+not\s+None|\bis\s+None)/.test(after.replace(/^['"\])]*/, '')))
            continue;
        return true;
    }
    return false;
}
const logCall = new RegExp(String.raw `\b(?:console\.(?:log|info|debug|warn|error)|print|logger\.\w+|logging\.\w+|log\.\w+|puts)\s*\([^)\n]*` + secretEnvRef);
export function scanProtections(path, text) {
    if (!codeFile.test(path) && !/\.(?:env|ya?ml|json|toml)$/i.test(path))
        return [];
    const findings = [];
    const lines = text.split(/\r?\n/);
    lines.forEach((line, i) => {
        for (const [re, label] of tlsOff)
            if (re.test(line)) {
                findings.push(finding('PROTECTION_DISABLED', 'medium', path, i + 1, 'TLS certificate verification disabled (' + label + ')', 'Connections accept any certificate, so anyone on the network path can read or change the traffic, including tokens.', 'Remove it. For a self-signed server, trust that one certificate (ca option) instead of turning verification off.'));
                break;
            }
        if (logCall.test(line) && loggedValue(line))
            findings.push(finding('SECRET_IN_LOG', 'medium', path, i + 1, 'A secret environment variable is written to a log', 'Logs end up in hosting dashboards, error trackers and screenshots, where the secret is readable by many more people.', 'Log whether the value is set, never the value: console.log("STRIPE_SECRET_KEY set:", Boolean(process.env.STRIPE_SECRET_KEY))'));
    });
    // CORS: any origin together with cookies/credentials.
    const anyOrigin = /\borigin\s*:\s*(?:['"]\*['"]|true\b)|Access-Control-Allow-Origin['"]?\s*[,:]\s*['"]\*['"]|allow_origins\s*=\s*\[\s*['"]\*['"]\s*\]/;
    const creds = /\bcredentials\s*:\s*true\b|Access-Control-Allow-Credentials['"]?\s*[,:]\s*['"]true['"]|allow_credentials\s*=\s*True/;
    const o = anyOrigin.exec(text);
    if (o && creds.test(text))
        findings.push(finding('PROTECTION_DISABLED', 'medium', path, lineAt(text, o.index), 'CORS allows any origin together with credentials', 'Any website a signed-in user visits can call this API with their cookies and read the response.', 'List the exact origins of your frontend instead of * or true.'));
    // Debug mode in production settings.
    if (/(?:^|\/)(?:settings|production|prod)\.py$/i.test(path) && !/(?:dev|local|test)/i.test(basename(path))) {
        const d = /^\s*DEBUG\s*=\s*True\b/m.exec(text);
        if (d)
            findings.push(finding('PROTECTION_DISABLED', 'medium', path, lineAt(text, d.index), 'Django DEBUG = True in settings', 'Debug pages show source code, settings and environment details to anyone who triggers an error.', 'Read it from the environment: DEBUG = os.environ.get("DEBUG") == "1".'));
    }
    const flask = /\bapp\.run\([^)]*debug\s*=\s*True/.exec(text);
    if (flask)
        findings.push(finding('PROTECTION_DISABLED', 'medium', path, lineAt(text, flask.index), 'Flask debug mode enabled in app.run', 'The Werkzeug debugger lets anyone who can reach an error page run code on the server.', 'Never enable debug outside local development; use an environment flag.'));
    return findings;
}
/** Per-file app checks. Supabase SQL needs the whole project: use scanSupabaseSql for that. */
export function scanAppFile(path, text) {
    return [...scanFirebaseRules(path, text), ...scanStripeWebhook(path, text), ...scanProtections(path, text)];
}
