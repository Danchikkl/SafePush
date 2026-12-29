/**
 * The same change by another route. An agent can turn off TLS checks with the editor, with
 * `sed -i`, with a here-document or through an MCP server, and can run the SQL of a migration
 * directly. This turns those calls into the file edits they amount to, so every check that reads
 * an edit also reads them. Only literal text is followed: variables and separate scripts are not.
 */
import { existsSync, readFileSync, statSync } from 'node:fs';
import { resolve } from 'node:path';
import { isShellTool, parseCommand } from './shell.mjs';
const isRecord = (v) => typeof v === 'object' && v !== null && !Array.isArray(v);
/** SQL run against a live database is judged like a new migration with this name. */
export const LIVE_SQL = 'live-database.sql';
const SQL_CLIENT = /^(?:psql|mysql|mariadb|pgcli|mycli|sqlcmd|cockroach|usql)$/;
const SQL_WORD = /\b(?:alter|create|drop|delete|truncate|update|grant|revoke|insert)\b/i;
function read(file) {
    try {
        return existsSync(file) && statSync(file).isFile() && statSync(file).size <= 1_000_000 ? readFileSync(file, 'utf8') : '';
    }
    catch {
        return '';
    }
}
const printed = (c) => /^(?:echo|printf|Write-Output)$/i.test(c.name) ? c.args.filter(a => !/^-[neE]+$/.test(a)).join(' ').replace(/\\n/g, '\n') : '';
/** SQL text a shell command or MCP call runs directly; null when there is none. */
export function liveSql(tool, input) {
    if (tool.startsWith('mcp__')) {
        const sql = [input.query, input.sql, input.statement].filter((v) => typeof v === 'string').join(';\n');
        return SQL_WORD.test(sql) ? sql : null;
    }
    if (!isShellTool(tool) || typeof input.command !== 'string')
        return null;
    const parsed = parseCommand(tool, input.command);
    if (!parsed)
        return null;
    const parts = [];
    for (const c of parsed) {
        const supabase = (c.name === 'supabase' || /^(?:npx|pnpx|bunx)$/.test(c.name) && c.args.includes('supabase')) && c.args.includes('db') && c.args.some(a => /^(?:execute|query)$/.test(a));
        if (!SQL_CLIENT.test(c.name) && !supabase)
            continue;
        parts.push(...c.args.filter(a => /\s/.test(a)), ...c.args.filter(a => /^(?:-c|--command|-e|--execute)=?\S+/.test(a)), c.heredoc, ...parsed.map(printed));
    }
    const sql = parts.filter(Boolean).join(';\n');
    return SQL_WORD.test(sql) ? sql : null;
}
function shellWrites(tool, command, cwd) {
    const parsed = parseCommand(tool, command);
    if (!parsed)
        return [];
    const out = [], append = />>/.test(command);
    const write = (file, content, add = append) => {
        if (!content.trim() || !file || /^(?:\/dev\/|\d$|&|\$)/.test(file))
            return;
        out.push({ tool: 'Write', input: { file_path: resolve(cwd, file), content: add ? read(resolve(cwd, file)) + '\n' + content : content } });
    };
    parsed.forEach((c, i) => {
        const piped = c.heredoc || printed(c) || (parsed[i - 1] ? printed(parsed[i - 1]) || parsed[i - 1].heredoc : '');
        if (/^(?:cat|echo|printf|Write-Output|)$/i.test(c.name))
            for (const f of c.outputs)
                write(f, c.heredoc || printed(c));
        if (c.name === 'tee')
            for (const f of c.args.filter(a => !a.startsWith('-')))
                write(f, piped, c.args.some(a => /^(?:-a|--append)$/.test(a)));
        if (/^(?:Set-Content|Add-Content|Out-File|sc|ac)$/i.test(c.name)) {
            const value = (n) => { const at = c.args.findIndex(a => n.test(a)); return at < 0 ? undefined : c.args[at + 1]; };
            const plain = c.args.filter((a, k) => !a.startsWith('-') && !/^-(?:Encoding|Path|FilePath|LiteralPath|Value|InputObject)$/i.test(c.args[k - 1] ?? ''));
            const file = value(/^-(?:Path|FilePath|LiteralPath)$/i) ?? plain[0];
            write(file ?? '', value(/^-(?:Value|InputObject)$/i) ?? plain.find(a => a !== file) ?? (piped || (parsed[i - 1]?.name === '' ? parsed[i - 1].args.join(' ') : '')), /^(?:Add-Content|ac)$/i.test(c.name));
        }
        if (c.name === 'sed' && c.args.some(a => /^-\w*i|^--in-place/.test(a))) {
            const scripts = c.args.flatMap(a => [...a.matchAll(/(?:^|;\s*)[\d,$]*s([/|#,@])((?:\\.|(?!\1).)*)\1((?:\\.|(?!\1).)*)\1(\w*)/g)]);
            for (const f of c.args.filter(a => !a.startsWith('-') && existsSync(resolve(cwd, a)))) {
                const before = read(resolve(cwd, f));
                let after = before;
                for (const [, d, from, to, flags] of scripts) {
                    try {
                        const re = new RegExp(from.replaceAll('\\' + d, d), (flags.includes('g') ? 'g' : '') + 'm' + (/i/i.test(flags) ? 'i' : ''));
                        after = after.replace(re, () => to.replaceAll('\\' + d, d));
                    }
                    catch { /* a sed expression JavaScript cannot read */ }
                }
                if (before && after !== before)
                    out.push({ tool: 'Write', input: { file_path: resolve(cwd, f), content: after } });
            }
        }
    });
    return out;
}
/** File tools of MCP servers, seen as Claude Code's own. */
function mcpFile(tool, input) {
    const name = tool.split('__').pop() ?? '';
    const path = [input.path, input.file_path, input.filepath, input.filename].find((v) => typeof v === 'string');
    const many = Array.isArray(input.paths) ? input.paths.filter((v) => typeof v === 'string').slice(0, 200) : [];
    if (/^(?:read|get|view|open|cat)_?(?:\w+_)?(?:files?|contents?)(?:_|$)|^(?:readFile|read)$/i.test(name))
        return (path ? [path] : many).map(p => ({ tool: 'Read', input: { file_path: p } }));
    if (!path || !/(?:write|edit|create|update|replace|append|put)/i.test(name))
        return [];
    if (Array.isArray(input.edits)) {
        const edits = input.edits.filter(isRecord).map(e => ({ old_string: String(e.oldText ?? e.old_string ?? e.old_text ?? ''), new_string: String(e.newText ?? e.new_string ?? e.new_text ?? '') }));
        return [{ tool: 'MultiEdit', input: { file_path: path, edits } }];
    }
    const content = [input.content, input.contents, input.text, input.file_text].find((v) => typeof v === 'string');
    return content === undefined ? [] : [{ tool: 'Write', input: { file_path: path, content } }];
}
export function equivalents(tool, input, cwd) {
    const calls = tool.startsWith('mcp__') ? mcpFile(tool, input) : isShellTool(tool) && typeof input.command === 'string' ? shellWrites(tool, input.command, cwd) : [];
    const sql = liveSql(tool, input);
    if (sql)
        calls.push({ tool: 'Write', input: { file_path: LIVE_SQL, content: sql } });
    return calls.slice(0, 50);
}
