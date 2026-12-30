import type { RuleId } from './types.mjs';

/** One plain-language entry per rule. Record<RuleId> keeps this complete at compile time. */
const rules: Record<RuleId, string> = {
  KNOWN_SECRET: 'Possible exposed token.\nNever test someone else\'s credentials. If it is yours: revoke or rotate it at the provider, replace every use, and check Git history. Deleting the line is not enough once it was pushed.',
  GENERIC_SECRET_ASSIGNMENT: 'A sensitive variable appears to contain a long literal.\nCheck it locally. If it is real, revoke it and load it from a server-side environment variable. This is a heuristic and can be wrong.',
  TRACKED_ENV_FILE: 'A .env file is in the Git index.\n1. If it was pushed or otherwise exposed, rotate the credentials in it.\n2. Add .env to .gitignore (safepush init).\n3. git rm --cached -- path/to/.env stops tracking it and keeps your local file. Commit that.\nIgnoring a file never untracks it, and old Git commits still contain it.',
  CLIENT_EXPOSED_SECRET_NAME: 'NEXT_PUBLIC_, VITE_ and REACT_APP_ variables can end up in the browser bundle, where anyone can read them.\nPublic identifiers are fine. Server secrets must lose the prefix and be used only in server code.',
  ENV_GITIGNORE_MISSING: '.gitignore does not cover .env and .env.*, so real values could be committed.\nRun safepush init. It does not untrack files that are already committed.',
  ENCODED_SECRET: 'A known token format appears after decoding base64, hex or URL encoding.\nEncoding does not protect a secret. Treat it as exposed: rotate it and remove it from the code.',
  AGENT_CONFIG_SECRET: 'An agent or MCP configuration file contains what looks like a credential.\nThese files are often committed and read by the model. Reference an environment variable instead, and rotate the value if it was shared.',
  AGENT_CONFIG_RISK: 'An agent or MCP configuration contains a risky setting or instruction.\nMake sure you wrote it. In a repository you downloaded, treat it as untrusted.',
  HIDDEN_UNICODE: 'The file contains invisible or direction-changing characters.\nThey can hide instructions from you while an agent still reads them. Remove them unless the language needs them.',
  SUPABASE_RLS_DISABLED: 'A table in an exposed schema has no Row Level Security.\nAnyone with the public anon key, which ships in your frontend, can read and change it.\nFix: alter table public.your_table enable row level security; then add policies for who may do what.',
  SUPABASE_POLICY_OPEN: 'A policy lets people write every row.\nusing (true) matches everything, and a policy without TO applies to everyone, signed in or not. Naming it "Service role" changes nothing: service_role bypasses RLS anyway.\nFix: using ((select auth.uid()) = user_id), or drop the policy if only your server writes.',
  SUPABASE_DEFINER_EXPOSED: 'A SECURITY DEFINER function ignores Row Level Security, and in an exposed schema anyone can call it through /rest/v1/rpc.\nFix: revoke execute on function … from public, anon; or check auth.uid() inside it. Also add set search_path = \'\'.',
  SUPABASE_VIEW_BYPASSES_RLS: 'A view runs with its owner\'s rights, so it shows rows that Row Level Security would hide.\nFix: alter view … set (security_invoker = true);',
  SUPABASE_BUCKET_PUBLIC: 'A storage bucket is public, so its files are served without any policy check.\nAnyone with a link can open them.\nFix: keep it private and use createSignedUrl(), unless every file is meant for everyone.',
  SUPABASE_POLICY_USER_METADATA: 'A policy trusts user_metadata, which every signed-in user can change from the browser.\nA user could make themselves an admin.\nFix: use app_metadata or a roles table that users cannot write to.',
  FIREBASE_RULES_OPEN: 'Firebase rules allow access without checking who is asking.\nFix: require request.auth != null and compare request.auth.uid with the owner of the document.',
  STRIPE_WEBHOOK_UNVERIFIED: 'A Stripe webhook is handled without checking its signature.\nAnyone who finds the URL can send a fake "payment succeeded" event.\nFix: stripe.webhooks.constructEvent(rawBody, signature, endpointSecret).',
  PROTECTION_DISABLED: 'A security protection is switched off in code, such as TLS certificate checks or CSRF protection.\nFix the cause (often a missing CA certificate or a wrong origin) instead of disabling the check.',
  SECRET_IN_LOG: 'A secret-looking value is written to a log.\nLogs are copied to many places. Log whether the value is set, never the value.',
};
export const ruleIds = Object.keys(rules);
export const explainRule = (rule: string): string | null => Object.hasOwn(rules, rule) ? rules[rule as RuleId] : null;
