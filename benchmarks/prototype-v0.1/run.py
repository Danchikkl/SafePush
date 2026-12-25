import pathlib,json,os,csv,time,subprocess as sp,resource,sys
P=pathlib.Path
root=P.cwd()
cmd={
'SafePush':['node',str(root/'cli/cli.mjs'),'scan','.','--json'],
'Gitleaks':'gitleaks dir . --no-banner --redact --report-format json --report-path ../gl.json --exit-code 0'.split(),
'detect-secrets':'detect-secrets scan --all-files --no-verify .'.split(),
'TruffleHog':'trufflehog filesystem . --json --no-verification --no-update'.split(),
'Secretlint':['secretlint','--format','json','--output','../sl.json','--secretlintrc','../.secretlintrc.json','**/*'],
'Trivy':'trivy fs --scanners secret --offline-scan --skip-db-update --skip-java-db-update --skip-check-update --skip-version-check --disable-telemetry --format json .'.split()}
def run(n):
 t=time.monotonic()
 p=sp.run(cmd[n],cwd='corpus',env=dict(os.environ,GIT_CEILING_DIRECTORIES=str(root)),capture_output=True,timeout=180)
 sec=time.monotonic()-t
 if p.returncode not in ([0,1] if n in ('SafePush','Secretlint') else [0]):raise ValueError(p.stderr[:700])
 if n=='SafePush':
  d=json.loads(p.stdout);assert d['filesScanned']==2560
  a=[x['file'] for x in d['findings']]
 if n=='Gitleaks':
  a=[x['File'] for x in json.loads(P('gl.json').read_text())];P('gl.json').unlink()
 if n=='detect-secrets':a=list(json.loads(p.stdout)['results'])
 if n=='TruffleHog':a=[json.loads(x)['SourceMetadata']['Data']['Filesystem']['file'] for x in p.stdout.splitlines() if x.strip()]
 if n=='Secretlint':
  report=json.loads(P('sl.json').read_text());assert len(report)==2560; a=[x['filePath'] for x in report if x['messages']];P('sl.json').unlink()
 if n=='Trivy':a=[x['Target'] for x in json.loads(p.stdout)['Results'] if x.get('Secrets')]
 a={P(x).name for x in a}
 assert a and a<={x.name for x in P('corpus').iterdir()}
 R=resource.getrusage(resource.RUSAGE_CHILDREN)
 return [round(sec,4),round(R.ru_utime+R.ru_stime,4),R.ru_maxrss,sorted(a)]
if len(sys.argv)>1:
 print(json.dumps(run(sys.argv[1])));sys.exit()
names=[n for n in cmd if n!='Secretlint'];pred={}
with open('timings.csv','w') as f:
 w=csv.writer(f);w.writerow(['tool','pass','elapsed_s','cpu_s','maxrss_KiB'])
 for i in range(6):
  for n in names[i:]+names[:i]:
   sec,cpu,rss,a=json.loads(sp.check_output([sys.executable,'run.py',n]))
   print(i,n,len(a),sec,flush=True);w.writerow([n,i,sec,cpu,rss]);f.flush()
   assert set(a)==pred.setdefault(n,set(a))
 sec,cpu,rss,a=json.loads(sp.check_output([sys.executable,'run.py','Secretlint']));names.append('Secretlint');pred['Secretlint']=set(a);w.writerow(['Secretlint',1,sec,cpu,rss])
 with open('results.csv','w') as out:
  w=csv.writer(out);reader=csv.reader(open('labels.csv'));w.writerow(next(reader)+names)
  for row in reader:w.writerow(row+[int(row[0] in pred[n]) for n in names])
