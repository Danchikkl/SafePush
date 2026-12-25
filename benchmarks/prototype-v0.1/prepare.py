"""Export only the measured SafePush modules to a new directory outside Git."""
from pathlib import Path
import tempfile, shutil, subprocess, hashlib
src=Path(__file__).resolve().parent
dest=Path(tempfile.mkdtemp(prefix='safepush-study-'))
rev='1d057680204778a4b31869f70459f398ac0a6e5d'
for p in src.iterdir():
    if p.is_file() and not p.is_symlink():
        shutil.copy2(p,dest/p.name)
for folder in ['previous','reference']:
    shutil.copytree(src/folder,dest/folder)
(dest/'cli').mkdir()
for line in (src/'frozen.sha256').read_text().splitlines():
    digest, rel=line.split()
    if not rel.startswith('cli/'):
        continue
    data=subprocess.check_output(['git','show',rev+':plugin/dist/'+Path(rel).name],cwd=src)
    # Text export during the original experiment added a terminal newline.
    for candidate in [data,data+b'\n']:
        if hashlib.sha256(candidate).hexdigest()==digest:
            (dest/rel).write_bytes(candidate)
            break
    else:
        raise ValueError('Unexpected module bytes: '+rel)
(dest/'cli/cli.mjs').chmod(0o755)
print(dest)
