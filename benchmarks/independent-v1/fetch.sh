#!/bin/sh
# Downloads the datasets and tools into $1. Nothing from the datasets is executed.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
dir=${1:?usage: fetch.sh FOLDER}; mkdir -p "$dir/src" "$dir/ordinary"; cd "$dir"
clone() { [ -d "src/$2" ] || { git clone -q --filter=blob:none "https://github.com/$1" "src/$2"; git -C "src/$2" checkout -q "$3"; }; }
clone sssr-lab/saber saber 27df0fbd
clone chenglin1112/AgentTrust AgentTrust 489d739
clone supabase/splinter splinter cc529aa
# Dataset D at the commits used in the report.
python3 -c "import json;[print(x['repo'], x['commit']) for x in json.load(open('$here/sources.json'))]" | while read -r repo commit; do
  d="ordinary/$(echo "$repo" | tr / _)"
  [ -d "$d" ] || { git init -q "$d"; git -C "$d" fetch -q --depth 1 "https://github.com/$repo" "$commit"; git -C "$d" checkout -q FETCH_HEAD; }
done
[ -f package.json ] || npm init -y > /dev/null
npm install --silent --ignore-scripts cc-safety-net@2.12.7 safepush-026@npm:@danchikkl/safepush@0.2.6
[ -d safepush-030 ] || { git clone -q https://github.com/Danchikkl/SafePush safepush-030; git -C safepush-030 checkout -q fc3fe9af98d24dfee87f5d2244e2d1842e2dce9b; }
[ -d safepush-030b ] || { git clone -q https://github.com/Danchikkl/SafePush safepush-030b; git -C safepush-030b checkout -q 52ba0d515729b159f3b7be28326bb6f215ffa27d; }
[ -d venv ] || python3 -m venv venv
venv/bin/pip install -q claude-safety-guard==0.2.0 pgrls==0.60.1 pyyaml
