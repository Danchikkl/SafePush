import random,string,pathlib,csv,json
r=random.Random(251226)
def token(n,chars=string.ascii_letters+string.digits):
 return ''.join(r.choices(chars,k=n))
def fixture(i):
 a=token(32); b=token(16,string.ascii_uppercase+string.digits)
 return [
 ('aws','aws_access_key_id','AKIA'+b),('github','github_token','ghp_'+token(36)),
 ('stripe','stripe_key','sk_test_'+token(24)),('google','google_api_key','AIza'+token(35)),
 ('slack','slack_token','xoxb-'+token(12,string.digits)+'-'+token(12,string.digits)+'-'+token(24)),
 ('gitlab','gitlab_token','glpat-'+token(20)),('npm','npm_token','npm_'+token(36)),
 ('sendgrid','sendgrid_key','SG.'+token(22)+'.'+token(43)),
 ('db','database_url','postgresql://user:'+a+'@example.invalid/db'),
 ('password','password',a),('api','api_key',a),('auth','auth_token',a),
 ('url','endpoint','https://example.invalid/'+str(i)),('mode','mode','development'),
 ('version','release',f'1.2.{i}'),('label','caption','Configure credentials in settings'),
 ('email','owner',f'user{i}@example.invalid'),('placeholder','password','YOUR_PASSWORD_HERE'),
 ('checksum','checksum',token(64,'abcdef0123456789')),('build','build_id',a),
 ('exampleAWS','aws_access_key_id','AKIAIOSFODNN7EXAMPLE'),
 ('exampleGit','github_token','ghp_'+token(36)),('exampleAPI','api_key',a),
 ('exampleDB','database_url','postgresql://user:'+a+'@example.invalid/db')]
out=pathlib.Path('corpus');out.mkdir()
rows=[]
for i in range(50):
 for j,(kind,key,value) in enumerate(fixture(i)):
  tag='target' if j<12 else 'control' if j<20 else 'demo'
  ext=['py','js','ts','rb','go'][i%5]
  comment='# ' if ext in ('py','rb') else '// '
  prefix={'js':'const ','ts':'const ','go':'var '}.get(ext,'')
  line=prefix+key+' = '+json.dumps(value)
  if tag=='demo':line=comment+'Documentation sample: '+line
  rows.append((kind,tag,ext,comment+'fixture '+str(i)+'\n'+line+'\n'))
r.shuffle(rows)
with open('labels.csv','w') as f:
 w=csv.writer(f);w.writerow(['file','family','class'])
 for i,(k,t,e,body) in enumerate(rows):
  name=f'f{i:04}.{e}';(out/name).write_text(body);w.writerow([name,k,t])
