/** The file an Edit, MultiEdit or Write call changes, as it is on disk and as it will be. */
import { existsSync, readFileSync, statSync } from 'node:fs';
import { isAbsolute, resolve } from 'node:path';

type Json = Record<string, unknown>;
const isRecord = (v: unknown): v is Json => typeof v === 'object' && v !== null && !Array.isArray(v);
const MAX_BYTES = 1_000_000;

export function editedFile(tool: string, input: Json, cwd: string): { file: string; before: string; after: string } | null {
  if (!['Write', 'Edit', 'MultiEdit'].includes(tool) || typeof input.file_path !== 'string') return null;
  const file = input.file_path;
  let before = '';
  try {
    const full = isAbsolute(file) ? file : resolve(cwd, file);
    if (existsSync(full) && statSync(full).isFile() && statSync(full).size <= MAX_BYTES) before = readFileSync(full, 'utf8');
  } catch { /* a new or unreadable file */ }
  let after = before;
  if (tool === 'Write') after = typeof input.content === 'string' ? input.content : '';
  else for (const e of Array.isArray(input.edits) ? input.edits.filter(isRecord) : [input]) {
    const from = String(e.old_string ?? ''), to = String(e.new_string ?? '');
    if (from && after.includes(from)) after = e.replace_all === true ? after.split(from).join(to) : after.replace(from, () => to);
    else after += '\n' + to;
  }
  return after.length > MAX_BYTES ? null : { file, before, after };
}
