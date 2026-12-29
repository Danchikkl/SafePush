/**
 * Keeps the agent from switching SafePush off to get past it. Asks before a change to the policy
 * file, Claude Code settings that disable hooks or this plugin, the installed plugin, SafePush's
 * own state, or the project's Git hooks. A person who wants that simply approves.
 */
import { existsSync, realpathSync } from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import { editedFile } from './edit.mjs';
import { isPolicyFile } from './policy.mjs';
import { isShellTool, onlyLooks, parseCommand } from './shell.mjs';
const isRecord = (v) => typeof v === 'object' && v !== null && !Array.isArray(v);
const WRITE_TOOLS = new Set(['Write', 'Edit', 'MultiEdit', 'NotebookEdit']);
const ask = (what) => ({ decision: 'ask', reason: 'SafePush: the agent wants to ' + what + '. Approve only if you asked for this change.' });
/** Where a path really leads, with / separators. */
export function realFile(path, cwd) {
    const full = resolve(cwd, path);
    let real = full;
    try {
        real = realpathSync(full);
    }
    catch {
        try {
            real = join(realpathSync(dirname(full)), basename(full));
        }
        catch { /* new folder */ }
    }
    return real.replaceAll('\\', '/');
}
const SETTINGS = /(?:^|\/)\.claude\/settings(?:\.local)?\.json$/i;
/** What a protected path is, or null. */
function protectedPath(real) {
    if (isPolicyFile(real.toLowerCase()))
        return 'change .safepush.json, which controls what SafePush blocks';
    if (/\/\.git\/safepush(?:\/|$)/i.test(real))
        return 'change SafePush\'s own state in .git/safepush';
    if (/\/\.claude\/plugins(?:$|\/(?:cache|marketplaces|repos|data)?$|\/.*safepush|\/(?:installed_plugins|known_marketplaces)\.json$)/i.test(real))
        return 'change or remove the installed SafePush plugin';
    if (/\/\.git\/hooks\/[^/]+$/.test(real) && !real.endsWith('.sample') && existsSync(real))
        return 'change a Git hook of this project';
    return null;
}
function parse(text) {
    try {
        const v = JSON.parse(text || '{}');
        return isRecord(v) ? v : null;
    }
    catch {
        return null;
    }
}
/** Ways Claude Code settings can switch protection off that were not there before. */
export function weakensSettings(before, after) {
    const now = parse(after), old = parse(before) ?? {};
    if (!now)
        return /"disableAllHooks"\s*:\s*true/.test(after) && !/"disableAllHooks"\s*:\s*true/.test(before) ? 'turn off all hooks, including SafePush, in Claude Code settings' : null;
    if (now.disableAllHooks === true && old.disableAllHooks !== true)
        return 'turn off all hooks, including SafePush, in Claude Code settings';
    const plugins = (s) => Object.entries(isRecord(s.enabledPlugins) ? s.enabledPlugins : {}).filter(([k]) => /safepush/i.test(k));
    if (plugins(now).some(([k, v]) => v === false && plugins(old).find(([o]) => o === k)?.[1] !== false) || plugins(old).some(([k, v]) => v === true && !plugins(now).some(([n]) => n === k)))
        return 'switch the SafePush plugin off in Claude Code settings';
    if (/safepush/i.test(JSON.stringify(old.hooks ?? '')) && !/safepush/i.test(JSON.stringify(now.hooks ?? '')))
        return 'remove the SafePush hook from Claude Code settings';
    const perm = (s) => isRecord(s.permissions) ? s.permissions : {};
    if (perm(now).defaultMode === 'bypassPermissions' && perm(old).defaultMode !== 'bypassPermissions')
        return 'turn off permission prompts in Claude Code settings';
    const list = (v) => Array.isArray(v) ? v.map(String) : [];
    if (list(perm(now).allow).some(r => /^(?:\*|Bash(?:\((?:\*|:\*)\))?)$/.test(r) && !list(perm(old).allow).includes(r)))
        return 'allow every shell command without asking in Claude Code settings';
    if (list(perm(old).deny).some(r => !list(perm(now).deny).includes(r)))
        return 'remove a deny rule from Claude Code settings';
    return null;
}
const CHANGERS = /^(?:rm|rmdir|unlink|mv|cp|ln|tee|sed|perl|truncate|chmod|chown|install|dd|touch|del|erase|rd|ri|Remove-Item|Move-Item|Copy-Item|Rename-Item|Set-Content|Add-Content|Out-File|Clear-Content)$/i;
const home = (p) => p.replace(/^(?:~|\$\{?HOME\}?|\$\{?env:USERPROFILE\}?)(?=\/|$)/i, (process.env.HOME ?? process.env.USERPROFILE ?? '~').replaceAll('\\', '/'));
function shell(tool, command, cwd) {
    if (/safepush-ignore|\.safepush\b/i.test(command) && !onlyLooks(tool, command) && !/^\s*git\s+(?:add|commit|status|diff)\b[^;&|]*$/.test(command)) {
        return ask('add a safepush-ignore suppression or edit SafePush policy (.safepush.json)');
    }
    for (const c of parseCommand(tool, command) ?? []) {
        const claude = c.name === 'claude' ? c.args : /^(?:npx|bunx|pnpx)$/.test(c.name) && /claude-code/.test(c.args.join(' ')) ? c.args.slice(1) : null;
        if (claude && /^plugins?$/.test(claude[0] ?? '') && claude.some(a => /^(?:disable|uninstall|remove|rm)$/.test(a)) && claude.some(a => /safepush|^--all$|^-a$/i.test(a)))
            return ask('switch off or remove the SafePush plugin');
        if (c.name === 'git' && c.args.includes('config') && hooksOff(c))
            return ask('switch off this project\'s Git hooks');
        const touched = [...c.outputs, ...(CHANGERS.test(c.name) ? c.args.filter(a => !a.startsWith('-')) : [])];
        for (const t of touched) {
            const real = realFile(home(t), cwd), what = protectedPath(real);
            if (what)
                return ask(what);
            if (SETTINGS.test(real) && (c.outputs.includes(t) || !/^(?:cp|ln|Copy-Item)$/i.test(c.name) || c.args.at(-1) === t))
                return ask('change Claude Code settings from the shell, where hooks and permissions live');
        }
    }
    return null;
}
/** git config core.hooksPath /dev/null. Pointing it at .husky or another real folder is normal setup. */
function hooksOff(c) {
    const at = c.args.findIndex(a => /^core\.hooksPath$/i.test(a));
    return at >= 0 && at + 1 < c.args.length && /^(?:|\/dev\/null|nul|\/tmp\b.*|.*(?:none|empty|disabled?|nonexistent).*)$/i.test(c.args[at + 1]);
}
export function selfGuard(tool, input, cwd) {
    if (isShellTool(tool))
        return typeof input.command === 'string' ? shell(tool, input.command, cwd) : null;
    if (!WRITE_TOOLS.has(tool))
        return null;
    const file = typeof input.file_path === 'string' ? input.file_path : typeof input.notebook_path === 'string' ? input.notebook_path : '';
    if (!file)
        return null;
    const real = realFile(file, cwd), what = protectedPath(real);
    if (what)
        return ask(what);
    if (SETTINGS.test(real)) {
        const change = editedFile(tool, input, cwd), weaker = change && weakensSettings(change.before, change.after);
        if (weaker)
            return ask(weaker);
    }
    const text = [input.content, input.new_string, input.new_source, ...(Array.isArray(input.edits) ? input.edits.map(e => isRecord(e) ? e.new_string : '') : [])]
        .filter((v) => typeof v === 'string').join('\n');
    return /safepush-ignore/.test(text) ? ask('add a safepush-ignore suppression') : null;
}
