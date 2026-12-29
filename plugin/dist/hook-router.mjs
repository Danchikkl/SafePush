/**
 * One entry point for every Claude Code hook event: `safepush hook claude`.
 * The plugin's hooks.json registers it for UserPromptSubmit, PreToolUse and PostToolUse.
 *
 *            stdin event JSON
 *                   |
 *        +----------+-----------+------------------+
 *        |                      |                  |
 * UserPromptSubmit         PreToolUse         PostToolUse
 *   promptGuard        every guard, strongest      outputGuard
 *        |             answer wins                  (redact)
 *        +----------+-----------+------------------+
 *                   |
 *            policy (mode, guards) -> audit log -> stdout JSON
 */
import { isAbsolute } from 'node:path';
import { audit } from './audit.mjs';
import { evaluateClaudeHook, hookOutput } from './claude-hook.mjs';
import { gitRoot } from './git.mjs';
import { outputGuard, promptGuard, sinkGuard } from './guards.mjs';
import { loadPolicy } from './policy.mjs';
import { deleteGuard } from './delete-guard.mjs';
import { recordTestRun, testHonestyGuard } from './test-honesty.mjs';
import { equivalents } from './equivalents.mjs';
import { lossGuard } from './loss-guard.mjs';
import { selfGuard } from './self-guard.mjs';
import { downgradeGuard, insecureCommand } from './downgrade-guard.mjs';
const isRecord = (v) => typeof v === 'object' && v !== null && !Array.isArray(v);
/** A block always wins over a question; several questions are shown together. */
function strongest(found) {
    const real = found.filter((d) => !!d);
    const deny = real.find(d => d.decision === 'deny');
    if (deny || real.length < 2)
        return deny ?? real[0] ?? null;
    return { decision: 'ask', reason: [...new Set(real.map(d => d.reason))].slice(0, 3).join('\n\n') };
}
export function routeClaudeHook(event, fallbackCwd = process.cwd()) {
    if (!isRecord(event))
        return '';
    const cwd = typeof event.cwd === 'string' && isAbsolute(event.cwd) ? event.cwd : fallbackCwd;
    const repo = gitRoot(cwd);
    const policy = loadPolicy(repo ?? cwd);
    const tool = typeof event.tool_name === 'string' ? event.tool_name : '';
    const input = isRecord(event.tool_input) ? event.tool_input : {};
    const log = (decision, guard) => audit(repo, { event: String(event.hook_event_name), tool, decision, guard });
    switch (event.hook_event_name) {
        case 'UserPromptSubmit': {
            if (!policy.guards.prompt || typeof event.prompt !== 'string')
                return '';
            const blocked = promptGuard(event.prompt);
            if (!blocked)
                return '';
            log(policy.mode === 'audit' ? 'audit' : 'block', 'prompt');
            return policy.mode === 'audit' ? '' : JSON.stringify(blocked);
        }
        case 'PreToolUse': {
            // The policy can switch guards off, so the agent must not change it, or SafePush, on its own.
            const tamper = selfGuard(tool, input, cwd);
            // The same change through the shell or an MCP server is checked like an edit.
            const calls = [{ tool, input }, ...equivalents(tool, input, cwd)];
            const decision = strongest([
                ...calls.flatMap(c => [
                    policy.guards.sinks && c.tool === tool ? sinkGuard(tool, input) : null,
                    policy.guards.deletes ? deleteGuard(c.tool, c.input, cwd, repo) : null,
                    evaluateClaudeHook({ ...event, tool_name: c.tool, tool_input: c.input }, cwd),
                    policy.guards.downgrade ? downgradeGuard(c.tool, c.input, cwd) : null,
                    policy.guards.tests ? testHonestyGuard(c.tool, c.input, cwd, repo, String(event.session_id ?? '')) : null,
                    c.tool !== tool ? selfGuard(c.tool, c.input, cwd) : null,
                ]),
                policy.guards.loss ? lossGuard(tool, input, repo) : null,
                policy.guards.downgrade ? insecureCommand(tool, input) : null,
                tamper,
            ]);
            // Even audit mode asks about tampering.
            if (policy.mode === 'audit' && tamper) {
                log('ask', 'policy');
                return hookOutput(tamper);
            }
            if (!decision)
                return '';
            log(policy.mode === 'audit' ? 'audit' : decision.decision, 'pre-tool');
            if (policy.mode === 'audit')
                return '';
            // strict mode escalates "ask" to "deny"
            return hookOutput(policy.mode === 'strict' ? { ...decision, decision: 'deny' } : decision);
        }
        case 'PostToolUse': {
            const note = policy.guards.tests ? recordTestRun(event, tool, input, repo, false, cwd) : null;
            const replaced = policy.guards.output ? outputGuard(tool, event.tool_response) : null;
            if (replaced)
                log('redact', 'output');
            const own = replaced && isRecord(replaced.hookSpecificOutput) ? replaced.hookSpecificOutput : null;
            if (!note)
                return replaced ? JSON.stringify(replaced) : ''; // redaction is not a block, so audit mode still redacts
            return JSON.stringify({ hookSpecificOutput: { hookEventName: 'PostToolUse', ...own, additionalContext: [own?.additionalContext, note].filter(Boolean).join('\n') } });
        }
        case 'PostToolUseFailure': {
            if (policy.guards.tests)
                recordTestRun(event, tool, input, repo, true, cwd);
            return '';
        }
        default:
            return '';
    }
}
