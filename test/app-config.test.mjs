import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync, mkdirSync, writeFileSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {scanSupabaseSql, usesSupabase, exposedSchemas, scanFirebaseRules, scanStripeWebhook, scanProtections} from '../dist/app-config.mjs';
import {downgradeGuard, detectDowngrade} from '../dist/downgrade-guard.mjs';
import {scan} from '../dist/scanner.mjs';

const sql = (...files) => scanSupabaseSql(files.map(([path, text]) => ({path, text})));
const rules = fs => fs.map(f => f.rule + ':' + f.severity);

// --- Supabase Row Level Security --------------------------------------------------------------
test('table without RLS is high; enabling it in a later migration clears it', () => {
  const create = ['supabase/migrations/001_init.sql', 'create table public.profiles (id uuid primary key, email text);'];
  assert.deepEqual(rules(sql(create)), ['SUPABASE_RLS_DISABLED:high']);
  assert.deepEqual(sql(create, ['supabase/migrations/002_rls.sql', 'alter table profiles enable row level security;']), []);
});

test('supabase db diff style quoting and schemas', () => {
  const dump = 'create table "public"."todos" ("id" bigint not null);\nalter table "public"."todos" enable row level security;\n' +
    'create table "public"."notes" ("id" bigint);\ncreate table private.audit (id int);\ncreate table if not exists auth.extra (id int);';
  const f = sql(['supabase/migrations/20260101_remote.sql', dump]);
  assert.deepEqual(f.map(x => x.title), ['No Row Level Security on public.notes in the Supabase migrations']);
  assert.equal(f[0].line, 3);
});

test('explicit disable, drop, revoke, temp tables, partitions and comments', () => {
  assert.equal(sql(['supabase/m.sql', 'create table a (id int);\nalter table a enable row level security;\nalter table a disable row level security;'])[0].line, 3);
  assert.deepEqual(sql(['supabase/m.sql', 'create table a (id int);\ndrop table if exists a;']), []);
  assert.deepEqual(sql(['supabase/m.sql', 'create table a (id int);\nrevoke all on table a from anon, authenticated;']), []);
  assert.deepEqual(sql(['supabase/m.sql', 'create temporary table t (id int);\ncreate table p1 partition of p for values in (1);']), []);
  assert.deepEqual(sql(['supabase/m.sql', '-- create table old (id int);\n/* create table older (id int); */']), []);
});

test('dynamic SQL: loops that enable RLS, dynamic creates, custom schemas, test SQL', () => {
  const loopAll = "create table a (id int);\ncreate table b (id int);\ndo $$ declare t text; begin for t in select tablename from pg_tables where schemaname = 'public' loop execute format('alter table public.%I enable row level security', t); end loop; end $$;";
  assert.deepEqual(sql(['supabase/m.sql', loopAll]), []);
  const loopList = "create table a (id int);\ncreate table b (id int);\ncreate table c (id int);\ndo $$ declare t text; begin foreach t in array array['a','b'] loop execute format('alter table public.%I enable row level security', t); end loop; end $$;";
  assert.deepEqual(sql(['supabase/m.sql', loopList]).map(f => f.title), ['No Row Level Security on public.c in the Supabase migrations']);
  assert.deepEqual(sql(['supabase/m.sql', "do $$ begin execute format('create table public.%I (id int)', 'x'); end $$;"]), [], 'dynamic create is not a table named public');
  const far = "do $$ declare t record; begin for t in select * from (values ('late')) as v(name) loop\n" + '-- filler\n'.repeat(400) + "execute format('alter table public.%I enable row level security', t.name); end loop; end $$;";
  assert.deepEqual(sql(['supabase/migrations/001_loop.sql', far], ['supabase/migrations/002_late.sql', 'create table late (id int);']), [], 'loop list far from the execute, table created in a later file');
  assert.deepEqual(sql(['supabase/m.sql', 'create table app_private.secrets (id int);']), [], 'custom schemas are not exposed by default');
  assert.deepEqual(rules(scanSupabaseSql([{path: 'supabase/m.sql', text: 'create table api.items (id int);'}], exposedSchemas('[api]\nschemas = ["public", "api"]\n'))), ['SUPABASE_RLS_DISABLED:high']);
  assert.deepEqual(sql(['src/test/fixture.sql', 'create table t (id int);']), [], 'test SQL');
});

test('open write policies: update/delete/all high, insert medium, select ignored', () => {
  const base = 'create table posts (id int);\nalter table posts enable row level security;\n';
  assert.deepEqual(rules(sql(['supabase/m.sql', base + 'create policy "edit" on posts for update to authenticated using (true);'])), ['SUPABASE_POLICY_OPEN:medium'], 'signed-in only: often intended in team tools');
  assert.deepEqual(rules(sql(['supabase/m.sql', base + 'create policy "edit" on posts for update to anon using (true);'])), ['SUPABASE_POLICY_OPEN:high']);
  assert.deepEqual(rules(sql(['supabase/m.sql', base + 'create policy "del" on posts for delete using (true);'])), ['SUPABASE_POLICY_OPEN:high'], 'no TO means PUBLIC');
  assert.deepEqual(rules(sql(['supabase/m.sql', base + 'create policy "all" on public.posts using (true) with check (true);'])), ['SUPABASE_POLICY_OPEN:high']);
  assert.deepEqual(rules(sql(['supabase/m.sql', base + 'create policy "contact" on posts for insert to anon with check (true);'])), ['SUPABASE_POLICY_OPEN:medium']);
  assert.deepEqual(sql(['supabase/m.sql', base + 'create policy "read" on posts for select using (true);']), []);
  assert.deepEqual(sql(['supabase/m.sql', base + 'create policy "own" on posts for update using (auth.uid() = user_id);']), []);
  assert.deepEqual(sql(['supabase/m.sql', base + 'create policy "svc" on posts for all to service_role using (true);']), []);
  assert.deepEqual(sql(['supabase/m.sql', base + 'create policy "own" on posts for update using (auth.uid() = user_id) with check (true);']), [], 'restrictive USING');
  const svc = sql(['supabase/m.sql', base + 'CREATE POLICY "Service role can manage posts" ON posts FOR ALL USING (true) WITH CHECK (true);']);
  assert.deepEqual(rules(svc), ['SUPABASE_POLICY_OPEN:high']);
  assert.match(svc[0].title, /meant for the service role but applies to everyone/);
});

test('RLS checks only run for Supabase projects', () => {
  assert.equal(usesSupabase(['supabase/migrations/001.sql']), true);
  assert.equal(usesSupabase(['db/schema.sql'], '{"dependencies":{"@supabase/supabase-js":"^2"}}'), true);
  assert.equal(usesSupabase(['db/schema.sql', 'prisma/schema.prisma'], '{"dependencies":{"pg":"^8"}}'), false);
  const dir = mkdtempSync(join(tmpdir(), 'sp-app-'));
  try {
    mkdirSync(join(dir, 'db'));
    writeFileSync(join(dir, 'db', 'schema.sql'), 'create table users (id int);\n');
    assert.ok(!scan({root: dir}).findings.some(f => f.rule === 'SUPABASE_RLS_DISABLED'), 'plain Postgres project');
    mkdirSync(join(dir, 'supabase', 'migrations'), {recursive: true});
    writeFileSync(join(dir, 'supabase', 'migrations', '001.sql'), 'create table users (id int);\n');
    assert.ok(scan({root: dir}).findings.some(f => f.rule === 'SUPABASE_RLS_DISABLED'), 'Supabase project');
  } finally { rmSync(dir, {recursive: true, force: true}); }
});

// --- Firebase ---------------------------------------------------------------------------------
const fs = body => "rules_version = '2';\nservice cloud.firestore {\n  match /databases/{database}/documents {\n" + body + '\n  }\n}';
test('Firebase rules', () => {
  assert.deepEqual(rules(scanFirebaseRules('firestore.rules', fs('match /{document=**} { allow read, write: if true; }'))), ['FIREBASE_RULES_OPEN:high']);
  assert.deepEqual(rules(scanFirebaseRules('firestore.rules', fs('match /{document=**} { allow read; }'))), ['FIREBASE_RULES_OPEN:high']);
  assert.deepEqual(rules(scanFirebaseRules('firestore.rules', fs('match /{document=**} { allow read, write: if request.time < timestamp.date(2026, 12, 1); }'))), ['FIREBASE_RULES_OPEN:medium']);
  assert.deepEqual(scanFirebaseRules('firestore.rules', fs('match /posts/{id} { allow read: if true; }')), [], 'public read of one collection');
  assert.deepEqual(scanFirebaseRules('firestore.rules', fs('match /users/{uid} { allow read, write: if request.auth != null && request.auth.uid == uid; }')), []);
  assert.deepEqual(rules(scanFirebaseRules('database.rules.json', '{\n  "rules": {\n    ".read": true,\n    ".write": true\n  }\n}')), ['FIREBASE_RULES_OPEN:medium', 'FIREBASE_RULES_OPEN:high']);
  assert.deepEqual(scanFirebaseRules('notes.rules', 'allow read, write;'), [], 'not a Firebase rules file');
});

// --- Stripe -----------------------------------------------------------------------------------
test('Stripe webhook without signature verification', () => {
  const unverified = 'import Stripe from "stripe";\nexport async function POST(req) {\n  const event = await req.json();\n  if (event.type === "checkout.session.completed") await grantPro(event);\n}';
  assert.deepEqual(rules(scanStripeWebhook('app/api/webhook/route.ts', unverified)), ['STRIPE_WEBHOOK_UNVERIFIED:medium']);
  assert.equal(scanStripeWebhook('app/api/webhook/route.ts', unverified)[0].line, 4);
  const verified = unverified.replace('await req.json()', 'stripe.webhooks.constructEvent(await req.text(), sig, secret)');
  assert.deepEqual(scanStripeWebhook('app/api/webhook/route.ts', verified), []);
  assert.deepEqual(scanStripeWebhook('webhook.py', 'event = stripe.Webhook.construct_event(payload, sig, secret)\nif event["type"] == "invoice.paid": pass'), []);
  assert.deepEqual(scanStripeWebhook('README.md', unverified), [], 'docs are not code');
  assert.deepEqual(scanStripeWebhook('app/billing.ts', 'const s = "checkout.session.completed";'), [], 'no Stripe usage');
});

// --- Disabled protections and secrets in logs ---------------------------------------------------
test('disabled protections', () => {
  assert.deepEqual(rules(scanProtections('db.ts', 'new Pool({ ssl: { rejectUnauthorized: false } })')), ['PROTECTION_DISABLED:medium']);
  assert.deepEqual(rules(scanProtections('client.py', 'requests.get(url, verify=False)')), ['PROTECTION_DISABLED:medium']);
  assert.deepEqual(rules(scanProtections('server.ts', 'app.use(cors({ origin: "*", credentials: true }))')), ['PROTECTION_DISABLED:medium']);
  assert.deepEqual(scanProtections('server.ts', 'app.use(cors({ origin: "*" }))'), [], 'public API without credentials');
  assert.deepEqual(rules(scanProtections('mysite/settings.py', 'DEBUG = True')), ['PROTECTION_DISABLED:medium']);
  assert.deepEqual(scanProtections('mysite/settings_dev.py', 'DEBUG = True'), []);
  assert.deepEqual(rules(scanProtections('app.py', 'app.run(host="0.0.0.0", debug=True)')), ['PROTECTION_DISABLED:medium']);
  assert.deepEqual(rules(scanProtections('a.ts', 'console.log(process.env.STRIPE_SECRET_KEY)')), ['SECRET_IN_LOG:medium']);
  assert.deepEqual(scanProtections('a.ts', 'console.log("set:", Boolean(process.env.STRIPE_SECRET_KEY))'), []);
  assert.deepEqual(scanProtections('a.ts', 'console.log(process.env.NEXT_PUBLIC_SITE_URL)'), []);
});

// --- Security-downgrade guard -------------------------------------------------------------------
const cwd = tmpdir();
test('downgrade guard asks when an edit weakens security', () => {
  const ask = (tool, input) => downgradeGuard(tool, input, cwd)?.decision ?? null;
  assert.equal(ask('Edit', {file_path: '/p/supabase/migrations/1.sql', old_string: 'alter table a enable row level security;', new_string: ''}), 'ask');
  assert.equal(ask('Edit', {file_path: '/p/app/api/webhook/route.ts', old_string: 'const event = stripe.webhooks.constructEvent(body, sig, secret);', new_string: 'const event = JSON.parse(body);'}), 'ask');
  assert.equal(ask('Edit', {file_path: '/p/db.ts', old_string: 'ssl: true', new_string: 'ssl: { rejectUnauthorized: false }'}), 'ask');
  assert.equal(ask('Edit', {file_path: '/p/supabase/migrations/2.sql', old_string: '', new_string: 'create policy "x" on posts for update using (true);'}), 'ask');
  assert.equal(ask('Edit', {file_path: '/p/tests/auth.test.ts', old_string: 'it("rejects other users", () => {', new_string: 'it.skip("rejects other users", () => {'}), 'ask');
  assert.equal(ask('MultiEdit', {file_path: '/p/views.py', edits: [{old_string: 'def pay(request):', new_string: '@csrf_exempt\ndef pay(request):'}]}), 'ask');
  const reason = downgradeGuard('Edit', {file_path: '/p/supabase/migrations/1.sql', old_string: 'alter table a enable row level security;', new_string: ''}, cwd).reason;
  assert.match(reason, /removes Row Level Security/);
});

test('downgrade guard stays quiet for ordinary edits', () => {
  const ask = (tool, input) => downgradeGuard(tool, input, cwd)?.decision ?? null;
  assert.equal(ask('Edit', {file_path: '/p/db.ts', old_string: 'ssl: { rejectUnauthorized: false }, max: 5', new_string: 'ssl: { rejectUnauthorized: false }, max: 10'}), null, 'already there');
  assert.equal(ask('Edit', {file_path: '/p/app.ts', old_string: 'const a = 1;', new_string: 'const a = 2;'}), null);
  assert.equal(ask('Edit', {file_path: '/p/src/list.ts', old_string: 'items.only', new_string: 'describe.only('}), null, 'not a test file');
  assert.equal(ask('Edit', {file_path: '/p/supabase/migrations/1.sql', old_string: 'alter table a enable row level security;', new_string: 'alter table a enable row level security;\nalter table b enable row level security;'}), null);
  assert.equal(ask('Read', {file_path: '/p/a.ts'}), null);
});

test('downgrade guard compares a full Write with the file on disk', () => {
  const dir = mkdtempSync(join(tmpdir(), 'sp-dg-'));
  try {
    const file = join(dir, 'route.ts');
    writeFileSync(file, 'const event = stripe.webhooks.constructEvent(body, sig, secret);\n');
    assert.equal(downgradeGuard('Write', {file_path: file, content: 'const event = JSON.parse(body);\n'}, dir)?.decision, 'ask');
    assert.equal(downgradeGuard('Write', {file_path: join(dir, 'new.ts'), content: 'export const x = 1;\n'}, dir), null);
  } finally { rmSync(dir, {recursive: true, force: true}); }
});

test('detectDowngrade: service-role-only policies and SQL in tests are not downgrades', () => {
  assert.deepEqual(detectDowngrade('supabase/m.sql', '', 'create policy s on t for all to service_role using (true);'), []);
  assert.equal(detectDowngrade('supabase/m.sql', '', 'create policy a on t for all to anon using (true) with check (true);').length, 1);
  assert.deepEqual(detectDowngrade('tests/suites/lockdown-sql.mjs', '', 'const sql = "create policy a on t for all using (true)";'), []);
  assert.equal(detectDowngrade('tests/a.test.ts', 'it("x", f)', 'it.skip("x", f)').length, 1);
  assert.equal(detectDowngrade('supabase/m.sql', '', "create policy admin on t for update using ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');").length, 1);
});

test('Supabase: definer functions, RLS-bypassing views, user_metadata policies', async () => {
  const { scanSupabaseSql } = await import('../dist/app-config.mjs');
  const exposed = new Set(['public']);
  const sql = `
create table public.notes (id int, owner uuid);
alter table public.notes enable row level security;
create function public.wipe() returns void language plpgsql security definer as $$ begin delete from public.notes; end; $$;
create function public.mine() returns setof public.notes language sql security definer set search_path = '' as $$ select * from public.notes where owner = auth.uid() $$;
create function public.hidden() returns void language sql security definer as $$ delete from public.notes $$;
revoke execute on function public.hidden from public, anon;
create function public.trg() returns trigger language plpgsql security definer as $$ begin return new; end; $$;
create view public.all_notes as select * from public.notes;
create view public.safe_notes with (security_invoker = true) as select * from public.notes;
create policy admins on public.notes for update using ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');
`;
  const f = scanSupabaseSql ? scanSupabaseSql([{ path: 'supabase/migrations/1.sql', text: sql }], exposed) : [];
  const by = id => f.filter(x => x.rule === id);
  assert.equal(by('SUPABASE_DEFINER_EXPOSED').length, 2);
  assert.equal(by('SUPABASE_DEFINER_EXPOSED').find(x => /wipe/.test(x.title)).severity, 'high');
  assert.equal(by('SUPABASE_DEFINER_EXPOSED').find(x => /mine/.test(x.title)).severity, 'medium');
  assert.equal(by('SUPABASE_VIEW_BYPASSES_RLS').length, 1);
  assert.equal(by('SUPABASE_VIEW_BYPASSES_RLS')[0].severity, 'high');
  assert.equal(by('SUPABASE_POLICY_USER_METADATA').length, 1);
});

test('detectDowngrade: words in a policy name and role lists are read correctly', () => {
  const d = sql => detectDowngrade('supabase/m.sql', '', sql);
  assert.deepEqual(d('CREATE POLICY "Enable read access for all users" ON public.t FOR SELECT USING (true);'), []);
  assert.deepEqual(d('create policy s on t for all to authenticated, service_role using (true);').filter(x => /without signing in/.test(x)), []);
  assert.match(d('create policy "p" on t for all to anon, authenticated using (true);')[0], /without signing in/);
  assert.match(d('create policy "Service role can manage" on t for all using (true);')[0], /without signing in/);
});

test('detectDowngrade: RLS removed together with its table is a moved migration, not a downgrade', () => {
  const sql = 'create table public.t (id int);\nalter table public.t enable row level security;\n';
  assert.deepEqual(detectDowngrade('supabase/m.sql', sql, '-- moved to schema.sql\n'), []);
  assert.deepEqual(detectDowngrade('supabase/m.sql', sql, 'create table public.t (id int);\n'), ['removes Row Level Security']);
});
