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
rmSync(to, { recursive: true, force: true });
mkdirSync(to, { recursive: true });
// Only modules that exist in src/: a stale dist/ (e.g. after switching branches) must not leak in.
// The plugin must not contain network code: scanning GitHub repositories is for the npm package only.
const EXCLUDED = new Set(['remote-scan.mjs']);
const files = readdirSync(join(root, 'src')).filter(name => name.endsWith('.mts')).map(name => name.replace(/\.mts$/, '.mjs')).filter(name => !EXCLUDED.has(name)).sort();
for (const name of files) if (!existsSync(join(from, name))) throw new Error('Missing dist/' + name + '. Run npm run build first.');
if (!files.includes('cli.mjs') || !files.includes('mcp.mjs')) throw new Error('Run npm run build first.');
// Always LF, so a build on Windows gives the same bytes as the committed files.
const copyText = (source, target) => writeFileSync(target, readFileSync(source, 'utf8').replaceAll('\r\n', '\n'));
for (const name of files) copyText(join(from, name), join(to, name));
copyText(join(root, 'LICENSE'), join(root, 'plugin', 'LICENSE'));
console.log('plugin/dist: ' + files.length + ' files');
