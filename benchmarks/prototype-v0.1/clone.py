import os,pathlib,tempfile,subprocess as sp,csv
P=pathlib.Path
os.environ.update(GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL=os.devnull)
cli=P('cli/cli.mjs').resolve()
def git(where,*args):
 return sp.run(['git','-c','user.name=Tester','-c','user.email=bench@example.invalid',*args],cwd=where,capture_output=True,check=True)
with open('clone.csv','w') as f:
 w=csv.writer(f);w.writerow(['trial','original_hook','clone_hook','hook_after_init'])
 for i in range(5):
  with tempfile.TemporaryDirectory() as d:
   orig=P(d)/'source';copy=P(d)/'copy'
   git(d,'init','-q',str(orig))
   def setup(folder):
    b=folder/'node_modules/.bin/safepush';b.parent.mkdir(parents=True);b.symlink_to(cli)
    sp.run(['node',cli,'init','.','--hook'],cwd=folder,capture_output=True,check=True)
   def hook(folder):return int((folder/'.git/hooks/pre-commit').is_file())
   setup(orig);git(orig,'add','.gitignore');git(orig,'commit','-qm','setup')
   git(d,'clone','-q',str(orig),str(copy))
   before=hook(copy);setup(copy)
   w.writerow([i,hook(orig),before,hook(copy)])
