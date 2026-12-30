/**
 * Evidence-first triage inspired by research on verified repair and
 * context-aware prioritization. This is NOT CVSS, reachability analysis,
 * proof of exploitation, or a reimplementation of those papers.
 * All strings are fixed descriptions, never copied from source contents.
 */
const observations = {
    KNOWN_SECRET: {
        evidence: { source: 'pattern', summary: 'A known credential-format pattern matched; validity was not tested.' },
        verify: 'Inspect the referenced line locally. If genuine, revoke or rotate the credential at its provider.',
    },
    TRACKED_ENV_FILE: {
        evidence: { source: 'git-index', summary: 'Git index lists a non-template .env file; this does not prove it was pushed.' },
        verify: 'Review tracked paths using git ls-files --cached. If committed, rotate any exposed credentials.',
    },
    GENERIC_SECRET_ASSIGNMENT: {
        evidence: { source: 'heuristic', summary: 'A sensitive-looking assignment matched a heuristic; false positives are possible.' },
        verify: 'Check the variable and its intended use locally; do not paste its value into an issue.',
    },
    CLIENT_EXPOSED_SECRET_NAME: {
        evidence: { source: 'heuristic', summary: 'A browser-public variable name looks sensitive; its value was not assessed.' },
        verify: 'Check whether the value is intentionally public and inspect the actual client bundle if deployed.',
    },
    ENCODED_SECRET: {
        evidence: { source: 'pattern', summary: 'A known credential format matched after base64, hex or URL decoding; validity was not tested.' },
        verify: 'Decode the referenced value locally. Encoding does not protect a secret; rotate it if genuine.',
    },
    AGENT_CONFIG_SECRET: {
        evidence: { source: 'configuration', summary: 'An AI agent or MCP configuration file contains a literal credential-like value.' },
        verify: 'Move the value to an environment variable or the OS keychain and reference it from the config.',
    },
    AGENT_CONFIG_RISK: {
        evidence: { source: 'configuration', summary: 'A project-level agent setting can redirect credentials or run commands before review.' },
        verify: 'Confirm who added the setting and whether it is needed in a shared repository.',
    },
    SUPABASE_RLS_DISABLED: {
        evidence: { source: 'configuration', summary: 'The Supabase SQL in the repository creates an exposed table and never enables Row Level Security on it (or disables it).' },
        verify: 'Open Supabase Dashboard > Table Editor or Advisors > Security: an unprotected table is marked there. The live database can differ from the migrations.',
    },
    SUPABASE_POLICY_OPEN: {
        evidence: { source: 'configuration', summary: 'A Supabase policy for writes uses (true), which matches every row.' },
        verify: 'Check whether the table holds per-user data. Public read-only tables are often intended; open writes rarely are.',
    },
    SUPABASE_DEFINER_EXPOSED: {
        evidence: { source: 'configuration', summary: 'A SECURITY DEFINER function in an exposed schema keeps the default EXECUTE grant to PUBLIC.' },
        verify: 'Check Supabase Dashboard > Advisors > Security for anon-executable security definer functions.',
    },
    SUPABASE_VIEW_BYPASSES_RLS: {
        evidence: { source: 'configuration', summary: 'A view in an exposed schema is created without security_invoker.' },
        verify: 'Supabase Advisors report this as a security definer view. Check whether the view exposes rows users should not see.',
    },
    SUPABASE_BUCKET_PUBLIC: {
        evidence: { source: 'pattern', summary: 'A SQL file creates or changes a storage bucket with public = true. The live setting was not checked.' },
        verify: 'Open Supabase Dashboard > Storage and check whether the bucket is marked Public and what it holds.',
    },
    SUPABASE_POLICY_USER_METADATA: {
        evidence: { source: 'configuration', summary: 'A Row Level Security policy reads user_metadata, which users can edit themselves.' },
        verify: 'Check what the policy grants; Supabase Advisors also flag policies referencing user_metadata.',
    },
    FIREBASE_RULES_OPEN: {
        evidence: { source: 'configuration', summary: 'Firebase security rules in the repository allow access without any condition.' },
        verify: 'Compare with the rules deployed in the Firebase console; the repository copy can be outdated.',
    },
    STRIPE_WEBHOOK_UNVERIFIED: {
        evidence: { source: 'heuristic', summary: 'A file handles Stripe event types but contains no signature verification call.' },
        verify: 'Search the codebase for constructEvent; verification may live in shared middleware.',
    },
    PROTECTION_DISABLED: {
        evidence: { source: 'pattern', summary: 'A setting that turns off a standard protection (TLS verification, CORS restriction, debug off).' },
        verify: 'Check whether this file runs in production or only in local development or tests.',
    },
    SECRET_IN_LOG: {
        evidence: { source: 'pattern', summary: 'A log statement includes an environment variable with a secret-like name.' },
        verify: 'Check whether the line prints the value itself or only whether it is set.',
    },
    HIDDEN_UNICODE: {
        evidence: { source: 'heuristic', summary: 'An agent instruction file contains invisible or bidirectional Unicode characters.' },
        verify: 'Inspect the line with a hex viewer or `cat -v`; legitimate instruction files rarely need these characters.',
    },
    ENV_GITIGNORE_MISSING: {
        evidence: { source: 'configuration', summary: 'Common .env ignore patterns were not detected; this is not a full Git ignore evaluation.' },
        verify: 'Review .gitignore and use git check-ignore for relevant paths; check tracked files separately.',
    },
};
export function addEvidence(finding, mode) {
    const observation = observations[finding.rule];
    let priority = 'review';
    if (finding.rule === 'TRACKED_ENV_FILE')
        priority = 'urgent';
    else if (finding.rule === 'KNOWN_SECRET' && finding.severity === 'high')
        priority = mode === 'staged' ? 'urgent' : 'high';
    return { ...finding, priority, evidence: { ...observation.evidence }, verify: observation.verify };
}
export function priorityOrder(priority) {
    return priority === 'urgent' ? 0 : priority === 'high' ? 1 : 2;
}
