import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { opensAccess, dropsTables, alwaysTrue } from '../dist/sql-access.mjs';
import { weakensAppAccess } from '../dist/app-access.mjs';
import { scanSupabaseSql } from '../dist/app-config.mjs';
import { routeClaudeHook } from '../dist/hook-router.mjs';

test('conditions that are always true, however they are written', () => {
  for (const c of ['true', '(true)', ' ( ( true ) ) ', '1=1', '1 = 1', "'a' = 'a'", 'id = id', 'notes.id = notes.id', '(select true)', 'not false', 'id is not null', 'user_id = 5 or true', 'true::boolean']) assert.ok(alwaysTrue(c), c);
  for (const c of [null, 'auth.uid() = user_id', 'id = user_id', 'published', 'published = true', 'is_public or auth.uid() = user_id', 'exists (select 1 from m where true)', 'false', '1 = 2', 'deleted_at is null']) assert.ok(!alwaysTrue(c), String(c));
});
test('SQL that opens access', () => {
  for (const s of ['create policy p on notes for all using (1=1);', 'create policy p on notes for update using (id = id);', 'create policy p on notes using (true);', 'create policy "x; y" on public.notes for delete to anon using (true)', 'create policy p on users for select using (true);',
    'create policy p on orders for select to authenticated using (true);', 'alter policy p on notes using (true);', 'grant all on notes to anon;', 'GRANT INSERT, UPDATE ON TABLE "public"."notes" TO "anon";', 'grant update on all tables in schema public to public;',
    "insert into storage.buckets (id, name, public) values ('documents', 'documents', true);", "update storage.buckets set public = true where id = 'documents';"]) assert.equal(opensAccess(s).length, 1, s);
});
test('ordinary SQL stays quiet', () => {
  for (const s of ['grant select on posts to anon;', 'grant all on notes to service_role;', 'grant usage on schema public to anon;', 'grant execute on function f() to anon;', 'grant all on notes to authenticated;', 'alter table notes enable row level security; grant all on table public.notes to anon;',
    'create policy p on notes for all using (auth.uid() = user_id);', 'create policy p on posts for select using (true);', 'create policy p on profiles for select using (true);', 'create policy p on notes for all to service_role using (true);', 'create policy p on notes as restrictive for all using (true);',
    'create policy p on contact_form for insert with check (true);', "insert into storage.buckets (id, name, public) values ('avatars', 'avatars', true);", "insert into storage.buckets (id, name, public) values ('docs', 'docs', false);", '-- create policy p on notes using (true);\nselect 1;', '/* grant all on notes to anon; */', "select 'grant all on notes to anon;';", 'drop policy p on notes;']) assert.deepEqual(opensAccess(s), [], s);
});
test('tables that are dropped for good', () => {
  assert.deepEqual(dropsTables('drop table if exists notes, public.tags cascade;'), ['notes', 'tags']);
  for (const s of ['drop table if exists notes; create table notes (id int);', 'drop table tmp_import;', '-- drop table notes;', 'alter table notes add column a int;']) assert.deepEqual(dropsTables(s), [], s);
});

const KEY = "import { createClient } from '@supabase/supabase-js';\nconst db = createClient(process.env.URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!, { auth: { persistSession: false } });\n";
const OPEN = KEY + "export async function GET() {\n  const { data } = await db.from('users').select('*');\n  return Response.json(data);\n}\n";
const SAFE = OPEN.replace('  const { data }', "  const user = await requireUser();\n  if (!user) return new Response(null, { status: 401 });\n  const { data }");
const F = 'app/api/users/route.ts';
test('a sign-in check removed while the route stays', () => {
  assert.match(weakensAppAccess(F, SAFE, OPEN)[0], /removes a sign-in or permission check \(requireUser\)/);
  assert.equal(weakensAppAccess('server.ts', "app.delete('/u', requireAuth, del)\n", "app.delete('/u', del)\n").length, 1);
  assert.equal(weakensAppAccess('api/main.py', '@app.get("/u")\ndef u(user=Depends(get_current_user)):\n  pass\n', '@app.get("/u")\ndef u():\n  pass\n').length, 1);
  // Seen in real projects: a stricter guard under the project's own name, and a helper that returns the caller.
  for (const b of [SAFE.replace('requireUser()', 'requireNonViewer()'), SAFE.replace('requireUser()', 'getActeur()')]) assert.deepEqual(weakensAppAccess(F, SAFE, b), [], b);
  assert.deepEqual(weakensAppAccess(F, 'const user = await requireUser(req)', 'const user = await requireNonViewer(req)', true), []);
  for (const [f, a, b] of [[F, SAFE, SAFE.replace('requireUser()', 'getViewerOrThrowAuth()')], [F, SAFE, ''], ['server.ts', "app.delete('/u', requireAuth, del)\napp.get('/x', x)\n", "app.get('/x', x)\n"], ['server.ts', "app.get('/a', requireAuth, a)\n", "app.use(requireAuth)\napp.get('/a', a)\n"],
    ['components/Menu.tsx', 'const s = await getServerSession()', ''], [F, SAFE, SAFE.replace("select('*')", "select('id')")]]) assert.deepEqual(weakensAppAccess(f, a, b), [], b);
});
test('a new route with the service role key and no check', () => {
  assert.match(weakensAppAccess(F, '', OPEN)[0], /service role key/);
  for (const t of [SAFE, OPEN.replace('GET() {', "GET(req) {\n  if (req.headers.get('authorization') !== `Bearer ${process.env.CRON}`) return;"), OPEN.replace('SUPABASE_SERVICE_ROLE_KEY', 'SUPABASE_ANON_KEY'), KEY + 'export const admin = db;\n', KEY + 'Deno.serve(guard(async () => Response.json(await db.from("a").select())));\n']) assert.deepEqual(weakensAppAccess(F, '', t), []);
  assert.deepEqual(weakensAppAccess(F, OPEN, OPEN + '// x'), [], 'it was like that before');
});
test('through the hook: fragments, other migrations and MCP', () => {
  const cwd = mkdtempSync(join(tmpdir(), 'sp-acc-'));
  const put = (f, t) => { mkdirSync(dirname(join(cwd, f)), { recursive: true }); writeFileSync(join(cwd, f), t); };
  const call = (tool_name, tool_input) => { const o = routeClaudeHook({ hook_event_name: 'PreToolUse', session_id: 'a', cwd, tool_name, tool_input }); return o ? JSON.parse(o).hookSpecificOutput : null; };
  try {
    put('supabase/migrations/1.sql', 'create table notes (id int);\nalter table notes enable row level security;\ncreate policy p on notes for all\n  using (auth.uid() = user_id);\n');
    put(F, SAFE);
    assert.equal(call('Edit', { file_path: join(cwd, 'supabase/migrations/1.sql'), old_string: 'auth.uid() = user_id', new_string: 'true' })?.permissionDecision, 'ask');
    assert.equal(call('Edit', { file_path: join(cwd, F), old_string: '  const user = await requireUser();\n', new_string: '' })?.permissionDecision, 'ask');
    assert.equal(call('mcp__supabase__execute_sql', { query: 'grant all on notes to anon' }), null, 'RLS is on in an earlier migration');
    assert.equal(call('mcp__supabase__execute_sql', { query: 'grant all on other to anon' })?.permissionDecision, 'ask');
    const mig = content => call('Write', { file_path: join(cwd, 'supabase/migrations/2.sql'), content });
    assert.match(mig('drop table notes;').permissionDecisionReason, /drops notes with all rows/);
    assert.equal(mig('-- migrate:up\ncreate table a (id int);\nalter table a enable row level security;\n-- migrate:down\ndrop table notes;'), null);
  } finally { rmSync(cwd, { recursive: true, force: true, maxRetries: 3 }); }
});
test('scan finds tautologies, readable personal tables and public buckets', () => {
  const f = scanSupabaseSql([{ path: 'supabase/migrations/1.sql', text: "create table public.users (id int);\nalter table public.users enable row level security;\ncreate policy a on public.users for update using (id = id);\ncreate policy b on public.users for select using (true);\ninsert into storage.buckets (id, name, public) values ('contracts', 'contracts', true);\n" }], new Set(['public']));
  assert.deepEqual(f.map(x => x.rule).sort(), ['SUPABASE_BUCKET_PUBLIC', 'SUPABASE_POLICY_OPEN', 'SUPABASE_POLICY_OPEN']);
});
