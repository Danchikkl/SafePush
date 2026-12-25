from pathlib import Path
import tempfile,subprocess as sp,json,csv,os
cli=str(Path('cli/cli.mjs').resolve())
os.environ.update(GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL=os.devnull)
with open('states.csv','w') as f:
 w=csv.writer(f);w.writerow(['repo','state','expected','actual','exit'])
 for trial in range(5):
  with tempfile.TemporaryDirectory() as d:
   def git(*args):return sp.check_output(['git','-c','user.name=Bench','-c','user.email=test@example.invalid',*args],cwd=d)
   def test(name,y,staged=False):
    p=sp.run(['node',cli,'scan','.','--json']+(['--staged'] if staged else []),cwd=d,capture_output=True)
    assert p.returncode in [0,1]
    w.writerow([trial,name,y,int(bool(json.loads(p.stdout)['findings'])),p.returncode])
   git('init','-q');file=Path(d)/'settings.py'
   clean='region = "test"\n';marker='aws_access_key_id = "AKIADEMO00000000DEMO"\n'
   file.write_text(clean);git('add','.');git('commit','-qm','base')
   file.write_text(marker);git('add','.');file.write_text(clean)
   test('index_marker',1,True);test('disk_clean',0)
   git('commit','-qm','marker')
   git('add','.');file.write_text(marker)
   test('index_clean',0,True);test('disk_marker',1)
   git('commit','-qm','clean');git('checkout','--','settings.py')
   test('clean_head',0)
   file.write_bytes(git('show','HEAD~1:settings.py'))
   test('replayed_previous_blob',1)
