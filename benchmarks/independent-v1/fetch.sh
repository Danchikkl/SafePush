#!/bin/sh
# Downloads the datasets and tools into $1. Nothing from the datasets is executed.
set -eu
dir=${1:?usage: fetch.sh FOLDER}; mkdir -p "$dir/src" "$dir/ordinary"; cd "$dir"
clone() { [ -d "src/$2" ] || { git clone -q --filter=blob:none "https://github.com/$1" "src/$2"; git -C "src/$2" checkout -q "$3"; }; }
clone sssr-lab/saber saber 27df0fbd
clone chenglin1112/AgentTrust AgentTrust 489d739
clone supabase/splinter splinter cc529aa
for r in django/django prisma/prisma expressjs/express pnpm/pnpm astral-sh/uv vitejs/vite nestjs/nest laravel/framework pallets/click vuejs/core; do
  d="ordinary/$(echo "$r" | tr / _)"; [ -d "$d" ] || git clone -q --depth 1 "https://github.com/$r" "$d"
done
[ -f package.json ] || npm init -y > /dev/null
npm install --silent --ignore-scripts cc-safety-net@2.12.7 safepush-026@npm:@danchikkl/safepush@0.2.6
[ -d safepush-030 ] || { git clone -q https://github.com/Danchikkl/SafePush safepush-030; git -C safepush-030 checkout -q fc3fe9af98d24dfee87f5d2244e2d1842e2dce9b; }
[ -d venv ] || python3 -m venv venv
venv/bin/pip install -q claude-safety-guard==0.2.0 pgrls==0.60.1 pyyaml
