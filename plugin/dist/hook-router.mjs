/**
 * One entry point for every Claude Code hook event: `safepush hook claude`.
 * The plugin's hooks.json registers it for UserPromptSubmit, PreToolUse and PostToolUse.
 *
 *            stdin event JSON
 *                   |
 *        +----------+-----------+------------------+
 *        |                      |                  |
 * UserPromptSubmit         PreToolUse         PostToolUse
 *   promptGuard     sinkGuard -> evaluateClaudeHook   outputGuard
 *        |           (exfil)     (write/read/commit)    (redact)
 *        +----------+-----------+------------------+
 *                   |
 *            policy (mode, guards) -> audit log -> stdout JSON
 */
import { isAbsolute } from 'node:path';
import { audit } from './audit.mjs';
import { evaluateClaudeHook, hookOutput } from './claude-hook.mjs';
import { gitRoot } from './git.mjs';
import { isShellTool, onlyLooks } from './shell.mjs';
import { outputGuard, promptGuard, sinkGuard } from './guards.mjs';
import { isPolicyFile, loadPolicy } from './policy.mjs';
import { deleteGuard } from './delete-guard.mjs';
import { recordTestRun, testHonestyGuard } from './test-honesty.mjs';
import { downgradeGuard } from './downgrade-guard.mjs';
const isRecord = (v) => typeof v === 'object' && v !== null && !Array.isArray(v);
const WRITE_TOOLS = new Set(['Write', 'Edit', 'MultiEdit', 'NotebookEdit']);
/** An agent edit that writes the policy file or adds an inline suppression. */
function policyTamper(tool, input) {
    const file = typeof input.file_path === 'string' ? input.file_path : typeof input.notebook_path === 'string' ? input.notebook_path : '';
    if (WRITE_TOOLS.has(tool) && file && isPolicyFile(file)) {
        return { decision: 'ask', reason: 'SafePush: the agent wants to change .safepush.json, which controls what SafePush blocks. Approve only if you asked for this change.' };
    }
    const text = [input.content, input.new_string, input.new_source,
        ...(Array.isArray(input.edits) ? input.edits.map(e => isRecord(e) ? e.new_string : '') : [])]
        .filter((v) => typeof v === 'string').join('\n');
    const command = isShellTool(tool) && typeof input.command === 'string' ? input.command : '';
    if ((WRITE_TOOLS.has(tool) && /safepush-ignore/.test(text)) || (/safepush-ignore|\.safepush\.json/.test(command) && !onlyLooks(tool, command))) {
        return { decision: 'ask', reason: 'SafePush: the agent wants to add a safepush-ignore suppression or edit SafePush policy. Approve only if you asked to silence this finding.' };
    }
    return null;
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
            // The policy can switch guards off, so the agent must not change it on its own.
            // Checked before policy.mode: even audit mode asks.
            const tamper = policyTamper(tool, input);
            if (tamper) {
                log('ask', 'policy');
                return hookOutput(tamper);
            }
            // Secret exfiltration and the write/read/commit checks can deny; weakening security asks.
            const decision = (policy.guards.sinks ? sinkGuard(tool, input) : null)
                ?? (policy.guards.deletes ? deleteGuard(tool, input, cwd) : null) ?? evaluateClaudeHook(event, cwd)
                ?? (policy.guards.downgrade ? downgradeGuard(tool, input, cwd) : null)
                ?? (policy.guards.tests ? testHonestyGuard(tool, input, cwd, repo, String(event.session_id ?? '')) : null);
            if (!decision)
                return '';
            log(policy.mode === 'audit' ? 'audit' : decision.decision, 'pre-tool');
            if (policy.mode === 'audit')
                return '';
            // strict mode escalates "ask" to "deny"
            return hookOutput(policy.mode === 'strict' ? { ...decision, decision: 'deny' } : decision);
        }
        case 'PostToolUse': {
            const note = policy.guards.tests ? recordTestRun(event, tool, input, repo, false) : null;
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
                recordTestRun(event, tool, input, repo, true);
            return '';
        }
        default:
            return '';
    }
}
