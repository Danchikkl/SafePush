/**
 * Two access mistakes in server code that can be seen without running it:
 *   - an edit removes a sign-in check while the route stays
 *   - a new route uses the Supabase service role key, which ignores Row Level Security, and shows
 *     no sign of checking who is calling
 * It cannot tell whether a check that is present is the right one.
 */
const SERVER_FILE = /(?:^|\/)(?:api|routes?|server|controllers?|functions|actions|handlers?|middleware)(?:\/|\.\w+$)|(?:^|\/)(?:route|actions?|views|server|middleware|proxy|app|main|index)\.(?:[cm]?[jt]s|py)$|\.(?:controller|resolver|server)\.[jt]s$/i;
const CODE = /\.(?:[cm]?[jt]sx?|py|rb|php|go)$/i;
const CHECK = /\b(?:require(?:Auth\w*|User|Admin|Session|Login|Role|Permission\w*|SignedIn)|ensure(?:Auth\w*|LoggedIn|Admin)|isAuthenticated|authenticateToken|authenticateUser|checkAuth\w*|verify(?:Token|Session|Auth|User|Admin|Jwt|IdToken)|getServerSession|withAuth\w*|authMiddleware|assert(?:Admin|Auth\w*|User)|login_required|permission_required|user_passes_test|get_current_(?:active_)?user|authenticate_user!|before_action :authenticate\w*|currentUser\s*\(\s*\)|IsAuthenticated)\b!?|\bauth\s*\(\s*\)|\bauth\.(?:getUser|getSession|getClaims|protect|api\.getSession)\s*\(|\bpassport\.authenticate\s*\(/g;
const HANDLER = /\bexport\s+(?:default\s+)?(?:async\s+)?(?:function|const)\s+(?:GET|POST|PUT|PATCH|DELETE|handler|loader|action)\b|\bexport\s+default\s+(?:async\s+)?function\b|\bDeno\.serve\s*\(|\bserve\s*\(\s*(?:async\s*)?\(|\b(?:app|router|server|fastify|api)\.(?:get|post|put|patch|delete|all)\s*\(|@(?:app|router|api)\.(?:get|post|put|patch|delete|route)\s*\(|^\s*def\s+\w+\(request\b/gm;
const SERVICE_KEY = /SERVICE_ROLE\w*|\bSERVICE_KEY\b|\b(?:create|get)(?:Admin|Service(?:Role)?)(?:Supabase)?Client\b|\bsupabaseAdmin\b/i;
/** Anything that suggests the caller is checked, under whatever name. */
const LOOKS_CHECKED = /auth|session|getUser|current_?user|signature|verify|jwt|bearer|permission|\brole\s*[!=]==|isAdmin|cron|webhook|x-[\w-]*(?:key|secret|token)|(?:api|internal|shared)[_-]?(?:key|secret|token)|captcha|turnstile|\bguard|protect|require[A-Z]|with[A-Z]\w*\(/i;
/** Calls that guard a route under a project's own name: requireNonViewer(), withRole(), assertOwner(). */
const GUARD_CALL = /\b(?:require|ensure|assert|check|verify|enforce|with|guard|protect|authorize|can)(?=[A-Z_(])\w*\s*\(/g;
/** The route still turns callers away. */
const REFUSES = /\b40[13]\b|unauthori[sz]ed|unauthenticated|forbidden|redirect\s*\([^)]*(?:login|sign-?in)/i;
const strip = (t) => t.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/^\s*(?:\/\/|#).*$/gm, '').replace(/^\s*(?:import\b.*|from\s+\S+\s+import\b.*)$/gm, '');
const count = (re, t) => (t.match(re) ?? []).length;
export function weakensAppAccess(path, rawBefore, rawAfter, fragment = false) {
    const file = path.replaceAll('\\', '/');
    if (!CODE.test(file) || !SERVER_FILE.test(file))
        return [];
    const before = strip(rawBefore), after = strip(rawAfter), out = [];
    const had = before.match(CHECK) ?? [], has = after.match(CHECK) ?? [];
    if (had.length > has.length && count(HANDLER, after) >= count(HANDLER, before) && (fragment || count(HANDLER, after) > 0)) {
        // A check under a new name, or one shared check for all routes, replaces the old one.
        const old = new Set(before.match(/[\w$]+/g) ?? []);
        const replaced = [...new Set(after.match(/[\w$]+/g) ?? [])].some(w => !old.has(w) && /auth|session|user|permission|guard|access|protect|admin|verify/i.test(w));
        const shared = /\b(?:app|router|server)\.use\s*\([^)]*(?:auth|session|user|guard)/i.test(after) && !/\b(?:app|router|server)\.use\s*\([^)]*(?:auth|session|user|guard)/i.test(before);
        const left = [...has];
        const gone = had.find(h => { const i = left.indexOf(h); if (i >= 0)
            left.splice(i, 1); return i < 0; });
        const guards = count(GUARD_CALL, after.replace(CHECK, '')) > count(GUARD_CALL, before.replace(CHECK, ''));
        if (!replaced && !shared && !guards && !REFUSES.test(after) && gone)
            out.push('removes a sign-in or permission check (' + gone.replace(/\s*\($/, '').replace(/\s*\(\s*\)/, '()') + ') while the route stays');
    }
    if (!fragment) {
        const open = (t) => {
            const c = t.replace(/\bauth\s*:\s*\{[^{}]*\}/g, '').replace(/\w*SERVICE_(?:ROLE_)?KEY\w*|persistSession|autoRefreshToken|detectSessionInUrl/gi, '');
            return SERVICE_KEY.test(t) && count(HANDLER, t) > 0 && !count(CHECK, t) && !REFUSES.test(t) && !LOOKS_CHECKED.test(c);
        };
        if (open(after) && !open(before) && !out.length)
            out.push('has a route that uses the Supabase service role key, which ignores Row Level Security, and no visible check of who is calling');
    }
    return out;
}
