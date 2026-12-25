import csv,collections,statistics as st,pathlib
def read(p):return list(csv.DictReader(open(p+'.csv')))
r=read('results');t=read('timings')
tools=list(r[0])[7:]
assert len(set(x['file'] for x in r))==2560
with open('scores.csv','w') as f:
 w=csv.writer(f);w.writerow(['group','tool','tp','targets','fp','controls','recall_pct','control_alert_pct','F1_pct'])
 for g in ['all','dev','validation','holdout']+sorted(set(x['family'] for x in r))+sorted(set(x['ext'] for x in r)):
  a=[x for x in r if g=='all' or g in (x['family'],x['split'],x['ext'])]
  for n in tools+['SafePush+Gitleaks']:
   def hit(x):return any(int(x[k]) for k in n.split('+'))
   y=[x for x in a if x['class']=='target'];c=[x for x in a if x['class']=='control']
   tp=sum(map(hit,y));fp=sum(map(hit,c))
   row=[g,n,tp,len(y),fp,len(c),round(100*tp/len(y),2) if y else '',round(100*fp/len(c),2) if c else '',round(200*tp/(len(y)+tp+fp),2) if y else '']
   w.writerow(row)
   if g in ['all','holdout']:print(row)
with open('speed.csv','w') as f:
 w=csv.writer(f);w.writerow(['tool','seconds','cpu_seconds','max_RSS_MiB'])
 for n in tools:
  a=[x for x in t if x['tool']==n and x['pass']!='0']
  m=lambda k:st.median(float(x[k]) for x in a)
  row=[n,m('elapsed_s'),m('cpu_s'),round(m('maxrss_KiB')/1024,1)]
  w.writerow(row);print(row)
print('Distinct contents',len({pathlib.Path('corpus',x['file']).read_bytes() for x in r}))
