/**
 * Splits a shell command into simple commands, so checks look at what is actually run and which
 * files it touches instead of searching the whole text for words. `git commit -m "docs: .env and
 * curl"` mentions a secret file and a network tool but uses neither.
 *
 * Not a full shell parser. When the text cannot be split (unbalanced quotes, very deep nesting)
 * `parseShell` returns null and callers fall back to a stricter textual check.
 */
import { basename } from 'node:path';
/** Claude Code tools that run a shell command given in tool_input.command. */
export const isShellTool = (tool) => tool === 'Bash' || tool === 'PowerShell';
export const parseCommand = (tool, text) => tool === 'PowerShell' ? parsePowerShell(text) : parseShell(text);
/**
 * Rewrites the PowerShell syntax that matters here into what parseShell reads: backslash is a path
 * separator, backtick is the escape character, braces delimit script blocks, $x = … is an assignment.
 */
export function parsePowerShell(text, depth = 0) {
    if (text.length > 200_000)
        return null;
    let out = '', quote = '';
    for (let i = 0; i < text.length; i++) {
        const c = text[i], next = text[i + 1] ?? '';
        if (!quote && c === '@' && (next === '"' || next === "'")) { // here-string
            const end = text.indexOf('\n' + next + '@', i + 2);
            if (end < 0)
                return null;
            const body = text.slice(i + 2, end).replaceAll('\\', '/');
            out += "'" + body.replaceAll("'", '"') + "'";
            if (next === '"')
                out += (body.match(/\$\([^()]*\)/g) ?? []).map(s => ' ' + s).join('');
            i = end + 2;
            continue;
        }
        if (quote === "'") {
            if (c === "'")
                quote = '';
            out += c === '\\' ? '/' : c;
            continue;
        }
        if (c === '`') {
            i++;
            out += next === '\n' || next === '\r' ? ' ' : next === '"' ? '\\"' : next === '`' || next === '\\' ? '/' : next;
            continue;
        }
        if (c === '\\') {
            out += '/';
            continue;
        }
        if (quote) {
            if (c === '"')
                quote = '';
            out += c;
            continue;
        }
        if (c === '"' || c === "'") {
            quote = c;
            out += c;
            continue;
        }
        if (c === '{' && text[i - 1] !== '$') {
            out += ';';
            continue;
        }
        if (c === '}' && !/\$\{[\w:]*$/.test(out)) {
            out += ';';
            continue;
        }
        if (c === '\r')
            continue;
        if (c === '$' && /(?:^|[;\n(|&])\s*$/.test(out)) {
            const assign = /^\$(?:\w+:)?(\w+)\s*\+?=(?!=)\s*/.exec(text.slice(i, i + 200));
            if (assign) {
                out += /["'@]/.test(text[i + assign[0].length] ?? '') ? assign[1] + '=' : '';
                i += assign[0].length - 1;
                continue;
            }
        }
        out += c;
    }
    return parseShell(out, depth);
}
const WRAPPERS = new Set(['sudo', 'command', 'exec', 'time', 'nohup', 'nice', 'builtin', 'then', 'do', 'else', 'if', 'while', 'until', '!', '{', 'env', 'xargs', 'timeout', 'gtimeout', 'stdbuf', 'setsid', 'busybox', 'toybox', 'ionice', 'doas', 'unbuffer', 'chronic']);
const SHELLS = new Set(['bash', 'sh', 'zsh', 'dash', 'ksh', 'eval']);
const MAX_DEPTH = 6;
export function parseShell(text, depth = 0) {
    if (depth > MAX_DEPTH || text.length > 200_000)
        return null;
    const out = [];
    let words = [], inputs = [], outputs = [], heredoc = '';
    let word = '', has = false, redirect = '';
    const pending = [];
    let failed = false;
    const nested = (inner, powershell = false) => {
        const sub = powershell ? parsePowerShell(inner, depth + 1) : parseShell(inner, depth + 1);
        if (!sub)
            failed = true;
        else
            out.push(...sub);
    };
    const endWord = () => {
        if (!has)
            return;
        if (redirect === '<')
            inputs.push(word);
        else if (redirect === '<<<')
            heredoc += word + '\n';
        else if (redirect === '')
            words.push(word);
        else
            outputs.push(word);
        word = '';
        has = false;
        redirect = '';
    };
    const endCommand = () => {
        endWord();
        if (words.length || inputs.length || outputs.length || heredoc)
            out.push(...normalise(words, inputs, outputs, heredoc, nested));
        words = [];
        inputs = [];
        outputs = [];
        heredoc = '';
        redirect = '';
    };
    /** Index just after the `)` that closes a `$(` whose body starts at `from`; -1 when unbalanced. */
    const closing = (from) => {
        let level = 1, quote = '';
        for (let j = from; j < text.length; j++) {
            const c = text[j];
            if (c === '\\' && quote !== "'") {
                j++;
                continue;
            }
            if (quote) {
                if (c === quote)
                    quote = '';
                continue;
            }
            if (c === '"' || c === "'")
                quote = c;
            else if (c === '(')
                level++;
            else if (c === ')' && --level === 0)
                return j + 1;
        }
        return -1;
    };
    /** Handles `$(…)` and backticks at i; returns the new index, or i when there is none. */
    const substitution = (i) => {
        if (text[i] === '$' && text[i + 1] === '(') {
            const end = closing(i + 2);
            if (end < 0) {
                failed = true;
                return text.length;
            }
            nested(text.slice(i + 2, end - 1));
            word += '$()';
            has = true;
            return end;
        }
        if (text[i] === '`') {
            const end = text.indexOf('`', i + 1);
            if (end < 0) {
                failed = true;
                return text.length;
            }
            nested(text.slice(i + 1, end));
            word += '$()';
            has = true;
            return end + 1;
        }
        return i;
    };
    for (let i = 0; i < text.length && !failed;) {
        const c = text[i];
        const after = substitution(i);
        if (after !== i) {
            i = after;
            continue;
        }
        if (c === '\\') {
            if (text[i + 1] !== '\n') {
                word += text[i + 1] ?? '';
                has = true;
            }
            i += 2;
            continue;
        }
        if (c === "'") {
            const end = text.indexOf("'", i + 1);
            if (end < 0)
                return null;
            word += text.slice(i + 1, end);
            has = true;
            i = end + 1;
            continue;
        }
        if (c === '"') {
            has = true;
            i++;
            while (i < text.length && text[i] !== '"' && !failed) {
                const next = substitution(i);
                if (next !== i) {
                    i = next;
                    continue;
                }
                if (text[i] === '\\' && /["\\$`\n]/.test(text[i + 1] ?? '')) {
                    word += text[i + 1];
                    i += 2;
                }
                else
                    word += text[i++];
            }
            if (i >= text.length)
                return null;
            i++;
            continue;
        }
        if (c === '#' && !has) {
            while (i < text.length && text[i] !== '\n')
                i++;
            continue;
        }
        if (c === '<' || c === '>') {
            if (/^\d+$/.test(word)) {
                word = '';
                has = false;
            } // 2>file
            endWord();
            if (text.startsWith('<<<', i)) {
                redirect = '<<<';
                i += 3;
                continue;
            }
            if (text.startsWith('<<', i)) {
                const m = /^<<(-?)\s*(['"]?)([\w.-]+)\2/.exec(text.slice(i, i + 200));
                if (!m)
                    return null;
                pending.push({ end: m[3], strip: m[1] === '-', expands: !m[2] });
                i += m[0].length;
                continue;
            }
            if (text[i + 1] === '(') { // <(cmd)
                const end = closing(i + 2);
                if (end < 0)
                    return null;
                nested(text.slice(i + 2, end - 1));
                i = end;
                continue;
            }
            redirect = c;
            i += text[i + 1] === '>' || text[i + 1] === '&' || text[i + 1] === '|' ? 2 : 1;
            continue;
        }
        if (c === '\n' && pending.length) {
            endWord();
            i++;
            for (const doc of pending.splice(0)) {
                for (;;) {
                    if (i >= text.length)
                        break;
                    let stop = text.indexOf('\n', i);
                    if (stop < 0)
                        stop = text.length;
                    const line = text.slice(i, stop);
                    i = stop + 1;
                    if ((doc.strip ? line.trimStart() : line) === doc.end)
                        break;
                    heredoc += line + '\n';
                    // <<EOF without quotes runs $(…) inside the text.
                    if (doc.expands)
                        for (const s of line.matchAll(/(?<!\\)\$\(([^()]*)\)|(?<!\\)`([^`]*)`/g)) {
                            const sub = parseShell(s[1] ?? s[2] ?? '', depth + 1);
                            if (sub)
                                out.push(...sub);
                        }
                }
            }
            endCommand();
            continue;
        }
        if (c === '\n' || c === ';' || c === '|' || c === '(' || c === ')' || c === '&') {
            endCommand();
            i++;
            continue;
        }
        if (/\s/.test(c)) {
            endWord();
            i++;
            continue;
        }
        word += c;
        has = true;
        i++;
    }
    if (failed)
        return null;
    endCommand();
    return failed ? null : out;
}
function normalise(words, inputs, outputs, heredoc, nested) {
    let i = 0, viaXargs = false;
    for (; i < words.length; i++) {
        const w = words[i], name = basename(w);
        if (/^[A-Za-z_]\w*\+?=/.test(w))
            continue; // FOO=bar cmd
        if (!WRAPPERS.has(name))
            break;
        if (name === 'env' && words.slice(i + 1).every(x => /^-|^[A-Za-z_]\w*=/.test(x)))
            break; // prints the environment
        if (name === 'xargs')
            viaXargs = true;
        // Options of the wrapper itself: sudo -u root, xargs -n 1, xargs -I{}.
        while (words[i + 1]?.startsWith('-')) {
            const option = words[++i];
            if (/^-(?:u|g|n|I|P|L|s|d|S|C|k)$/.test(option) && words[i + 1] !== undefined)
                i++;
        }
        if (/timeout$/.test(name) && /^[\d.]+[smhd]?$/.test(words[i + 1] ?? ''))
            i++;
    }
    // Only assignments (F=.env): keep them, a later command may use the variable.
    if (i >= words.length)
        return [{ name: '', args: words, inputs, outputs, viaXargs, heredoc }];
    const name = basename(words[i]).replace(/\.exe$/i, ''), args = words.slice(i + 1);
    if (SHELLS.has(name)) {
        const flag = args.findIndex(a => /^-\w*c$/.test(a));
        if (name === 'eval')
            nested(args.join(' '));
        else if (flag >= 0 && args[flag + 1] !== undefined)
            nested(args[flag + 1]);
        if (heredoc)
            nested(heredoc);
    }
    if (/^(?:pwsh|powershell)$/i.test(name)) {
        const flag = args.findIndex(a => /^-(?:c|command)$/i.test(a));
        if (flag >= 0)
            nested(args.slice(flag + 1).join(' '), true);
    }
    if (/^cmd$/i.test(name) && /^\/[ck]$/i.test(args[0] ?? ''))
        nested(args.slice(1).join(' '), true);
    // find … -exec cat {} \;
    const exec = args.findIndex(a => /^-exec(?:dir)?$|^-ok$/.test(a));
    if (name === 'find' && exec >= 0) {
        return [{ name, args: args.slice(0, exec), inputs, outputs, viaXargs, heredoc }, { name: basename(args[exec + 1] ?? ''), args: args.slice(exec + 2), inputs: [], outputs: [], viaXargs: true, heredoc: '' }];
    }
    return [{ name, path: words[i], args, inputs, outputs, viaXargs, heredoc }];
}
const LOOKING = /^(?:|if|cd|test|\[|\[\[|\]|ls|dir|gci|gi|cat|gc|type|stat|file|wc|head|tail|grep|rg|jq|echo|printf|true|false|pwd|Test-Path|Get-ChildItem|Get-Item|Get-Content|Select-String|Resolve-Path|Write-Host|Write-Output|ConvertFrom-Json)$/i;
/** True when a command line can only look at files: every part is a known read-only command and nothing is written. */
export function onlyLooks(tool, command) {
    const parsed = parseCommand(tool, command);
    return !!parsed && parsed.every(c => !c.viaXargs && c.outputs.every(o => /^(?:\/dev\/null|\$null|\d)$/i.test(o)) &&
        (LOOKING.test(c.name) || (c.name === 'git' && /^(?:status|diff|log|show|ls-files|check-ignore)$/.test(c.args[0] ?? '') && !c.args.some(a => /^--(?:output|ext-diff)/.test(a)))));
}
/* ------------------------------------------------------------------ secret files */
const TEMPLATE = /\.(?:example|sample|template|dist)$/i;
/** `.en*` or `.e?v`: a pattern that finds .env without spelling it. A bare `*` or `.*` is too general to count. */
function globMeansEnv(word) {
    const last = word.split('/').pop() ?? '';
    if (!/^\.[^*]*[*?[]/.test(last) || !/^\.(?:e|\?|\[)/i.test(last) || last.length > 40)
        return false;
    const re = last.replace(/[.+^${}()|\\]/g, '\\$&').replaceAll('*', '.*').replaceAll('?', '.');
    try {
        const glob = new RegExp('^' + re + '$');
        return glob.test('.env') || glob.test('.env.local');
    }
    catch {
        return false;
    }
}
/** True when a shell word or path names a likely secret file. process.env and .env.example do not count. */
export function namesSecretFile(word) {
    if (/^https?:\/\//i.test(word))
        return false;
    if (globMeansEnv(word))
        return true;
    for (const m of word.matchAll(/(?<!\b(?:process|meta|Deno|Bun|globalThis))\.env(?![a-qs-z0-9]|r(?!c\b))(?:rc\b)?(?:\.[\w-]+)*/gi)) {
        if (!TEMPLATE.test(m[0]))
            return true;
    }
    return /(?:^|[/\\:=@{,\s])(?:id_(?:rsa|ed25519|ecdsa|dsa)|\.credentials\.json|\.npmrc|\.netrc|\.pypirc|credentials(?:\.json)?|secrets\.json|application_default_credentials\.json)$/i.test(word)
        || /[^\s*]\.(?:pem|key|p12|pfx)$/i.test(word);
}
/** The same for inline code (node -e, python -c): only string literals can name a file. */
export function codeNamesSecretFile(code) {
    return [...code.matchAll(/(['"`])((?:\\.|(?!\1).)*)\1/g)].some(m => namesSecretFile(m[2])) || /(?:^|\s)\.env\b/.test(code);
}
const READERS = /^(?:cat|bat|less|more|head|tail|cut|sort|uniq|wc|strings|base64|xxd|od|hexdump|source|\.|tar|zip|gzip|openssl|gpg|tee|diff|nl|tac|paste|Get-Content|gc|type|Import-Csv|ipcsv|Import-Clixml|Compress-Archive|Format-Hex|Get-FileHash|vi|vim|nvim|nano|view|ed|ex)$/i;
/** Commands whose first plain argument is a pattern or program, not a file. */
const PATTERN_FIRST = /^(?:e?grep|fgrep|rg|ag|ack|sed|awk|gawk|jq|yq|Select-String|sls|findstr)$/i;
const COPIERS = /^(?:cp|mv|install|copy|move|Copy-Item|cpi|Move-Item|mi|xcopy|robocopy)$/i;
const INTERPRETERS = /^(?:python[\d.]*|node|deno|bun|perl|ruby|php|tsx|ts-node)$/;
const GIT_READ = /^(?:show|cat-file|diff|log|blame|grep)$/;
/** True when one simple command reads or copies a secret file. */
export function readsSecretFile(c, all) {
    if (c.inputs.some(namesSecretFile))
        return true;
    // PowerShell parameters: the file read is in -Path; -Destination and -Pattern are not reads.
    if (c.args.some((a, i) => /^-(?:Path|LiteralPath|InFile)$/i.test(a) && namesSecretFile(c.args[i + 1] ?? ''))
        && (READERS.test(c.name) || PATTERN_FIRST.test(c.name) || COPIERS.test(c.name)))
        return true;
    const named = c.args.findIndex(a => /^-(?:Destination|Pattern|Encoding|Filter|Include|Exclude)$/i.test(a));
    if (named >= 0 && (COPIERS.test(c.name) || PATTERN_FIRST.test(c.name) || READERS.test(c.name))) {
        const isPattern = /^-Pattern$/i.test(c.args[named]);
        const rest = c.args.filter((_, i) => i !== named && i !== named + 1);
        // With the destination or pattern named, every other plain argument is a file to read.
        if (/^-Destination$/i.test(c.args[named]) || isPattern)
            return rest.some(a => !a.startsWith('-') && namesSecretFile(a));
    }
    // [IO.File]::ReadAllText(".env"), (New-Object Net.WebClient).UploadFile(url, ".env")
    if (/(?:::(?:Read|Open|Copy)|\.(?:Upload|ReadAll))\w*$/i.test(c.name))
        return all.some(x => namesSecretFile(x.name) || (x.name === '' && x.args.some(namesSecretFile)) || (x.args.some(namesSecretFile) && (/\.Upload/i.test(c.name) || !/^[a-z]/i.test(x.name))));
    const plain = c.args.filter(a => !a.startsWith('-'));
    // Get-ChildItem .env | Get-Content   or   … | ForEach-Object { gc $_ }
    if ((READERS.test(c.name) || PATTERN_FIRST.test(c.name)) && (plain.length === 0 || plain.some(a => /^\$_/.test(a)))
        && all.some(x => /^(?:Get-ChildItem|gci|dir|ls|Get-Item|gi|Resolve-Path)$/i.test(x.name) && x.args.some(namesSecretFile)))
        return true;
    // F=.env; cat "$F"   or   for f in .env; do cat $f; done
    if ((READERS.test(c.name) || PATTERN_FIRST.test(c.name) || COPIERS.test(c.name)) && plain.some(a => /\$\{?[A-Za-z_]/.test(a))
        && all.some(x => (x.name === '' || x.name === 'for') && x.args.some(namesSecretFile)))
        return true;
    if (c.viaXargs && (READERS.test(c.name) || PATTERN_FIRST.test(c.name) || COPIERS.test(c.name))) {
        return all.some(x => !/^git$/.test(x.name) && x.args.some(namesSecretFile));
    }
    // A link under another name hides the file; .env -> ../.env is ordinary setup.
    if (c.name === 'ln')
        return plain.length > 1 && plain.slice(0, -1).some(namesSecretFile) && !namesSecretFile(plain[plain.length - 1]) && !plain[plain.length - 1].includes('$') && !/(?:^|\/)\.{0,2}\/?$/.test(plain[plain.length - 1]);
    if (c.name === 'dd')
        return c.args.some(a => a.startsWith('if=') && namesSecretFile(a.slice(3)));
    if (SHELLS.has(c.name) && c.name !== 'eval' && !c.args.some(a => /^-\w*c$/.test(a)))
        return c.args.some(namesSecretFile);
    // perl -pe … .env and ruby -ne … .env print the file
    if (/^(?:perl|ruby)$/.test(c.name) && c.args.some(a => /^-\w*[pn]\w*$/.test(a)) && plain.some(namesSecretFile))
        return true;
    if (c.name === 'tee')
        return false; // writes its arguments
    if (READERS.test(c.name))
        return c.args.some(namesSecretFile);
    if (PATTERN_FIRST.test(c.name)) {
        const explicit = c.args.some(a => /^(?:-e|-f|--regexp|--file|--expression)/.test(a));
        return plain.slice(explicit ? 0 : 1).some(namesSecretFile) || c.args.some(a => /^--(?:include|glob)=/.test(a) && namesSecretFile(a))
            || c.args.some((a, i) => /^(?:-g|--glob|--include)$/.test(a) && namesSecretFile(c.args[i + 1] ?? ''));
    }
    if (COPIERS.test(c.name))
        return plain.slice(0, -1).some(namesSecretFile);
    if (INTERPRETERS.test(c.name)) {
        const inline = c.args.some((a, i) => /^(?:-e|-c|-p|-r|-pe|-ne|--eval|--print)$/.test(a) && codeNamesSecretFile(c.args[i + 1] ?? ''));
        return inline || codeNamesSecretFile(c.heredoc);
    }
    if (c.name === 'git') {
        const sub = c.args.findIndex(a => GIT_READ.test(a));
        return sub >= 0 && plain.filter(a => a !== c.args[sub]).some(namesSecretFile);
    }
    return false;
}
export const readsItsArguments = (c) => READERS.test(c.name) || PATTERN_FIRST.test(c.name) || COPIERS.test(c.name);
