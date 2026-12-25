from pathlib import Path
import shutil,csv,subprocess as sp,sys,json,os
base=Path.cwd();p=base/'previous'
text=(base/'run.py').read_text().split('names=[n for n in cmd')[0].replace('==2560','==1200')
(p/'recheck.py').write_text(text)
for src in ['cli','.secretlintrc.json']:
 if not (p/src).exists():(p/src).symlink_to(base/src)
os.chdir(p)
if not Path('corpus').exists():sp.run([sys.executable,'generate.py'],check=True)
tools=['SafePush','Gitleaks','detect-secrets','TruffleHog','Trivy','Secretlint']
pred={}
for n in tools:
 pred[n]=set(json.loads(sp.check_output([sys.executable,'recheck.py',n]))[3])
labels=list(csv.DictReader(open('labels.csv')))
with open('replay.csv','w') as f:
 w=csv.writer(f);w.writerow(['file','family','class']+tools)
 for r in labels:w.writerow(list(r.values())+[int(r['file'] in pred[n]) for n in tools])
for n in tools:print(n,[sum(r['file'] in pred[n] for r in labels if r['class']==c) for c in ['target','control','demo']])
