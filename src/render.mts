/** Terminal output for people. Machine formats (--json, --sarif) never pass through here. */
import type { Finding } from './types.mjs';

const color = !!process.stdout.isTTY && !process.env.NO_COLOR && process.env.TERM !== 'dumb';
const paint = (code: string) => (text: string) => color ? '\x1b[' + code + 'm' + text + '\x1b[0m' : text;
export const bold = paint('1'), dim = paint('2'), red = paint('31'), yellow = paint('33'), green = paint('32'), cyan = paint('36');

export const plural = (n: number, one: string, many = one + 's') => n + ' ' + (n === 1 ? one : many);
export const header = (version: string, ...parts: string[]) => bold('SafePush') + dim(' ' + [version, ...parts].join('  ·  '));

const MAX_PLACES = 5;

/** Findings with the same problem are shown once, with every place it occurs. */
export function renderFindings(findings: Finding[], where: (f: Finding) => string, verbose: boolean): string {
  const groups = new Map<string, Finding[]>();
  const ordered = [...findings].sort((a, b) => Number(b.severity === 'high') - Number(a.severity === 'high'));
  for (const f of ordered) {
    const key = f.severity + f.rule + f.title;
    groups.set(key, [...(groups.get(key) ?? []), f]);
  }
  const blocks: string[] = [];
  for (const group of groups.values()) {
    const f = group[0], high = f.severity === 'high';
    const lines = [(high ? red('✖ HIGH  ') : yellow('▲ CHECK ')) + bold(f.title)];
    const shown = verbose ? group : group.slice(0, MAX_PLACES);
    for (const g of shown) lines.push('    ' + cyan(where(g)));
    if (group.length > shown.length) lines.push(dim('    …and ' + (group.length - shown.length) + ' more (--verbose lists all)'));
    if (verbose) {
      lines.push('    Why:    ' + f.why);
      if (f.evidence) lines.push('    Seen:   ' + f.evidence.summary);
      if (f.verify) lines.push('    Verify: ' + f.verify);
    }
    lines.push('    Fix: ' + f.fix);
    if (verbose) lines.push(dim('    ' + f.rule));
    blocks.push(lines.join('\n'));
  }
  return blocks.join('\n\n');
}
export function counts(findings: Finding[]): string {
  const high = findings.filter(f => f.severity === 'high').length, rest = findings.length - high;
  return [high ? red(bold(high + ' high')) : '', rest ? yellow(rest + ' to check') : ''].filter(Boolean).join(', ');
}
export const clean = () => green('✔ No problems found.') + dim(' A clean scan does not prove an app is secure.');
