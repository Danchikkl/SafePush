import tempfile,pathlib,subprocess as sp,os,csv
P=pathlib.Path
cli=str(P('cli/cli.mjs').resolve())
os.environ.update(GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL=os.devnull)
with open('hook-results.csv','w') as f:
 w=csv.writer(f);w.writerow(['scenario','trial','commit_exit','commit_created','diagnostic'])
 for t in range(5):
  for case in ['clean','high','medium','absent','missing_cli','missing_node']:
   with tempfile.TemporaryDirectory() as d:
    def call(*args):return sp.run(args,cwd=d,check=True,capture_output=True)
    call('git','init','-q')
    if case!='absent':call('node',cli,'init','.','--hook')
    if case!='missing_cli':
     b=P(d)/'node_modules/.bin/safepush';b.parent.mkdir(parents=True);b.symlink_to(cli)
    val='public' if case=='clean' else 'AIza'+'DEMO'*8+'XYZ' if case=='medium' else 'AKIADEMO00000000DEMO'
    (P(d)/'settings.py').write_text('value = "'+val+'"\n')
    call('git','add','settings.py')
    import shutil
    env=os.environ.copy()
    if case=='missing_node':env['PATH']=d
    a=sp.run([shutil.which('git'),'-c','user.name=Bench','-c','user.email=b@example.invalid','commit','-qm','check'],cwd=d,env=env,capture_output=True)
    made=bool(call('git','rev-list','--all').stdout)
    assert made==(a.returncode==0)
    w.writerow([case,t,a.returncode,int(made),(a.stderr+a.stdout).decode().strip().replace('\n',' ')[:140]])
