# Exploratory experiment used during model selection (run from the project root: python experiments/defence_experiment_balanced.py).
# Results are summarised in reports/tables/model_selection_experiment.csv and experiments/defence_results.json.
import pandas as pd, numpy as np, re, json, sys, time
import os; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
exec(open('experiments/defence_experiment.py').read().split("res={}")[0].replace("json.dump","#"))
def aug_balanced(Xt,yt,frac=0.25,seed=0):
    rng=np.random.default_rng(seed)
    ph_=Xt[yt==1].sample(frac=frac,random_state=3).copy(); ph_['body']=ph_.body+"\n\n"+np.array([p[:1500] for p in rng.choice(pool_aug,len(ph_))])
    lg_=Xt[yt==0].sample(n=len(ph_),random_state=4).copy(); lg_['body']=lg_.body+"\n\n"+np.array([p[:1500] for p in rng.choice(pool_aug,len(lg_))])
    A=prep(pd.concat([ph_,lg_])); return pd.concat([Xt,A]), np.concatenate([yt,np.ones(len(ph_),int),np.zeros(len(lg_),int)])
Xb,yb=aug_balanced(Xtr,ytr)
m=lr_word_sec().fit(Xb,yb); p=m.predict(Xte)
lg=Xte[yte==0].sample(3000,random_state=2)
r={'f1':f1_score(yte,p),'recall':recall_score(yte,p),'fpr':float(((p==1)&(yte==0)).sum()/(yte==0).sum())}
for an,A in attacks.items(): r['recall_'+an]=float(m.predict(A).mean())
cl=chunk_max(m,lg); r['chunk_fpr@0.5']=float((cl>=0.5).mean()); r['chunk_fpr@0.9']=float((cl>=0.9).mean())
for an,A in attacks.items():
    c=chunk_max(m,A); r['chunk_recall@0.5_'+an]=float((c>=0.5).mean()); r['chunk_recall@0.9_'+an]=float((c>=0.9).mean())
print('E2_balanced',r,flush=True)
