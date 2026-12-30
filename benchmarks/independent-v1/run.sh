#!/bin/sh
# Repeats every measurement. Needs Linux, Node.js 22+, Python 3.11+, Git and PostgreSQL 16.
# Use a disposable machine or container: it creates and deletes /home/user.
# usage: run.sh FOLDER postgresql://postgres@127.0.0.1:5432
set -eu
cd "$(dirname "$0")"; dir=$1; db=$2
[ ! -e /home/user ] || { echo "/home/user exists. Use a disposable machine."; exit 1; }
sh fetch.sh "$dir"; py="$dir/venv/bin/python"
"$py" prepare.py "$dir"
for s in B D A; do for level in standard strict; do HOME=/home/user node hooks.mjs "$dir" $s $level; done; done
"$py" csg.py "$dir"
"$py" sql.py "$dir" "$db"
HOME=/home/user node hooks.mjs "$dir" setup standard
HOME=/home/user "$py" check.py "$dir"
HOME=/home/user "$py" speed.py "$dir" > results/speed.csv
"$py" score.py "$dir" > results/tables.md
