---
name: fix-access-errors
description: Fixes access and connection errors without removing protection. Use for "permission denied", "new row violates row-level security policy", empty results from Supabase, Firebase "missing or insufficient permissions", 401 and 403 responses, CORS errors, certificate errors and failing webhook signatures.
---

# Fix access errors without opening the app

An access error means a protection worked. Find out **why this request was refused**, then allow exactly that request. Turning the protection off also removes the error, and lets everyone else in too.

## Never do this to make an error disappear

- Disable Row Level Security, or add a write policy with `using (true)` or `with check (true)`.
- Use a service role or admin key in code that reaches the browser.
- Turn off certificate, login or webhook signature checks.
- Skip or loosen the test that shows the problem.

If the user asks for one of these directly, explain in one sentence what it would allow and offer the narrow fix. If they still want it, for example in a throwaway local project, it is their decision. Say how to undo it.

## Find the cause first

### Supabase and Postgres

| What you see | Usual cause |
|---|---|
| `permission denied for table` | The role lacks a grant. This is not about policies. |
| `new row violates row-level security policy` | No insert or update policy allows this row, or its owner column is empty or wrong. |
| An empty list and no error | No select policy matches, or the request is not signed in. |
| An insert works, but returning the new row fails | The insert is allowed but there is no select policy for that row. |
| An update changes nothing | Update also needs a select policy that matches the row. |
| Works in the SQL editor, fails in the app | The SQL editor runs as an administrator and skips policies. |

Before writing a policy, check that the request is really signed in. On a server, a client created without the user's session is anonymous, so `auth.uid()` is empty and a correct policy refuses it. Then the fix is to pass the session, not to change the policy.

A narrow starting point for rows that belong to one user. Adjust the names and keep only the actions the app needs:

```sql
alter table public.todos enable row level security;

create policy "Owners read their todos" on public.todos
  for select to authenticated
  using ((select auth.uid()) = user_id);

create policy "Owners add their todos" on public.todos
  for insert to authenticated
  with check ((select auth.uid()) = user_id);

create policy "Owners change their todos" on public.todos
  for update to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);
```

If the error is a missing grant, grant only what is needed to the `authenticated` role and keep Row Level Security on.

If only your server writes to a table, it needs no write policy: the server uses the service role, which skips policies. Keep that key on the server.

For teams, check membership in a table that users cannot edit. Do not store roles in `user_metadata`.

### Firebase

Require a signed-in user and compare them with the owner of the document:

```text
match /todos/{id} {
  allow read, update, delete: if request.auth != null && request.auth.uid == resource.data.ownerId;
  allow create: if request.auth != null && request.auth.uid == request.resource.data.ownerId;
}
```

If updates are allowed, also stop users from changing `ownerId`.

### Certificates

Do not disable verification. The usual fix is to add the provider's certificate authority: download it from the provider and pass it in the connection settings.

### CORS

List the exact addresses of the frontend. Do not combine "any origin" with credentials. If the browser reports CORS but the server returned an error, fix that error first: error responses often lack CORS headers.

### Webhook signatures

The usual cause is that a framework changed the body before the check. Verify against the raw, unparsed body, and check that the signing secret belongs to this endpoint and this mode, test or live.

## Then prove it

A fix is finished when both are true:

1. The request that failed now works.
2. A request that should fail still fails: another user, or nobody signed in.

Test the second case, or tell the user exactly how to test it. Then say in one or two sentences what the cause was, what is allowed now, and for whom.
