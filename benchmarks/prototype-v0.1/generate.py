import csv,random,string,json,pathlib
P=pathlib.Path
r=random.Random(20261225)
def token(n=32):return ''.join(r.choices(string.ascii_letters+string.digits,k=n))
families='aws github stripe password auth api checksum placeholder prose envref scheme integrity google openai publickey identifier postgres oauth digest docs'.split()
rows=[]
for rep in range(8):
 for ext in 'py js ts java go rb php rs cpp cs json yaml toml ini txt md'.split():
  a=token()
  data=[('aws_access_key_id','AKIA'+token(16).upper()),('github_token','ghp_'+token(36)),('stripe_key','sk_test_'+token(24)),('password',token(24)),('auth_token',token()),('api_key',token()),('checksum',r.randbytes(32).hex()),('password','YOUR_PASSWORD_HERE'),('message','Configure a private key before deployment'),('api_key','${API_KEY}'),('authorization','Bearer'),('integrity','sha512-'+token(86)+'=='),('google_api_key','AIza'+token(35)),('openai_api_key','sk-proj-'+token(48)),('public_key','PUBLIC_LABEL_FOR_UI'),('build_id',a),('database_url','postgresql://user:'+token(22)+'@example.invalid/db'),('client_secret',token(30)),('image','example.invalid/image@sha256:'+r.randbytes(32).hex()),('message','Example only: set API_KEY in your environment')]
  for i,(key,v) in enumerate(data,1):
   label='target' if i in [1,2,3,4,5,6,13,14,17,18] else 'control'
   split='dev' if i<=12 else 'validation' if i<=16 else 'holdout'
   if rep%2:key=key.upper()
   q=json.dumps(v)
   prefix=dict(js='const ',ts='const ',java='String ',go='var ',php='$',rs='let ',cpp='std::string ',cs='string ').get(ext,'')
   line=prefix+key+(' = ' if rep%4<2 else '=')+q+(';' if ext in 'js ts java php rs cpp cs'.split() else '')
   if ext=='json':line=json.dumps({key:v},indent=2)
   if ext=='yaml':line=key+': '+q
   if ext=='md':line='Configuration snippet\n\n```\n'+line+'\n```'
   eol='\r\n' if rep in (1,2,5,6) else '\n'
   body=eol*(rep//2)+line.replace('\n',eol)+eol
   rows.append((i,families[i-1],label,split,ext,rep,body))
r.shuffle(rows);P('corpus').mkdir()
with open('labels.csv','w') as f:
 w=csv.writer(f);w.writerow(['file','anchor','family','class','split','ext','variant'])
 for j,(i,k,y,s,e,v,b) in enumerate(rows):
  n=f'f{j:05}.{e}';(P('corpus')/n).write_bytes(b.encode());w.writerow([n,i,k,y,s,e,v])
