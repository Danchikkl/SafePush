// Keep installation and diagnostics on the same literal template.
export const preCommit = [
    '#!/bin/sh',
    '# Installed by SafePush. Requires locally installed devDependency.',
    'if [ ! -x "./node_modules/.bin/safepush" ]; then',
    '  echo "SafePush: missing local CLI. Run npm install (or remove the hook)." >&2',
    '  exit 1',
    'fi',
    './node_modules/.bin/safepush scan --staged',
    ''
  ].join('\n');
