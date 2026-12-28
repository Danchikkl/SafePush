#!/usr/bin/env node
// Copies the compiled CLI and MCP server into plugin/dist so the Claude Code plugin works
// straight from a Git checkout, without npm. SafePush has no runtime dependencies, so the
// compiled files are the whole program. CI rebuilds this folder and fails if it differs
// from what is committed, so the bundled code always matches src/.
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const from = join(root, 'dist');
const to = join(root, 'plugin', 'dist');
mkdirSync(to, { recursive: true });
// Only modules that exist in src/: a stale dist/ (e.g. after switching branches) must not leak in.
// The plugin must not contain network code: scanning GitHub repositories is for the npm package only.
const EXCLUDED = new Set(['remote-scan.mjs']);
const files = readdirSync(join(root, 'src')).filter(name => name.endsWith('.mts')).map(name => name.replace(/\.mts$/, '.mjs')).filter(name => !EXCLUDED.has(name)).sort();
for (const name of files) if (!existsSync(join(from, name))) throw new Error('Missing dist/' + name + '. Run npm run build first.');
if (!files.includes('cli.mjs') || !files.includes('mcp.mjs')) throw new Error('Run npm run build first.');
// Remove files that are no longer part of the plugin.
for (const name of readdirSync(to)) if (!files.includes(name)) rmSync(join(to, name), { recursive: true, force: true });
// Always LF, and leave a file alone when only its line endings differ. With core.autocrlf=true Git
// checks files out as CRLF, and rewriting one marks it as modified even though its content is the same.
const lf = path => readFileSync(path, 'utf8').replaceAll('\r\n', '\n');
const copyText = (source, target) => { if (!existsSync(target) || lf(target) !== lf(source)) writeFileSync(target, lf(source)); };
for (const name of files) copyText(join(from, name), join(to, name));
copyText(join(root, 'LICENSE'), join(root, 'plugin', 'LICENSE'));
console.log('plugin/dist: ' + files.length + ' files');
