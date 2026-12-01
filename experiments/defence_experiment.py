# Exploratory experiment used during model selection (run from the project root: python experiments/defence_experiment.py).
# Results are summarised in reports/tables/model_selection_experiment.csv and experiments/defence_results.json.
import time, pandas as pd, numpy as np, re, random, json, sys
import os; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from src.data_loader import load_clean
from src.threat_analysis import get_features
from src.features import normalize_text, security_feature_frame, FEATURE_NAMES
from src import models
from sklearn.pipeline import Pipeline
from sklearn.compose import ColumnTransformer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.metrics import f1_score, recall_score, precision_score
df=load_clean(); F=get_features(df)
df['text_norm']=[normalize_text(s,b) for s,b in zip(df.subject,df.body)]; df['text_char']=df.text_norm.str[:1500]
X=pd.concat([df[['subject','body','text_norm','text_char','source']],F],axis=1); y=df.label.values
def lr_word_sec():
    return Pipeline([("cols", ColumnTransformer([("word", models.word_tfidf(), "text_norm"),("sec", models.security_block(), FEATURE_NAMES)])),
                     ("clf", LogisticRegression(C=8.0, solver="liblinear", max_iter=3000))])
def prep(a):
    a=a.copy(); a['text_norm']=[normalize_text(s,b) for s,b in zip(a.subject,a.body)]; a['text_char']=a.text_norm.str[:1500]
    a[FEATURE_NAMES]=security_feature_frame(a).values; return a
Xtr,Xte,ytr,yte=train_test_split(X,y,test_size=0.2,stratify=df.source+df.label.astype(str),random_state=42)
legit_tr=Xtr[ytr==0]
pool_eval=legit_tr.sample(3000,random_state=5).body.str[:600].values   # used to attack test
pool_aug=legit_tr.drop(legit_tr.sample(3000,random_state=5).index).body.values  # disjoint for training augmentation
ph=Xte[yte==1].sample(2000,random_state=1).copy()
def goodword(a, k):
    a=a.copy(); a['body']=a.body+"\n\n"+np.array([" ".join(pool_eval[(i*3+j)%len(pool_eval)] for j in range(k)) for i in range(len(a))]); return prep(a)
attacks={'gw1':goodword(ph,1),'gw3':goodword(ph,3)}
# augmentation
rng=np.random.default_rng(0)
aug=Xtr[ytr==1].sample(frac=0.25,random_state=3).copy()
aug['body']=aug.body+"\n\n"+rng.choice(pool_aug,len(aug))
aug=prep(aug)
Xaug=pd.concat([Xtr,aug]); yaug=np.concatenate([ytr,np.ones(len(aug),int)])
def chunk_max(m, A, size=800):
    base=m.predict_proba(A)[:,1]
    rows=[];idx=[]
    for i,(s,b) in enumerate(zip(A.subject,A.body)):
        paras=[p for p in re.split(r'\n\s*\n',b) if p.strip()] or [b]
        # windows of consecutive paragraphs up to size chars
        for p in paras:
            rows.append({'subject':s,'body':p[:size]}); idx.append(i)
    C=prep(pd.DataFrame(rows)); pc=m.predict_proba(C)[:,1]
    mx=pd.Series(pc).groupby(idx).max().reindex(range(len(A))).values
    return np.maximum(base,mx)
res={}
for name,(Xt,yt) in {'C_base':(Xtr,ytr),'E_augmented':(Xaug,yaug)}.items():
    t=time.time(); m=lr_word_sec().fit(Xt,yt)
    p=m.predict(Xte); r={'fit_s':round(time.time()-t),'f1':f1_score(yte,p),'precision':precision_score(yte,p),'recall':recall_score(yte,p),'fpr':float(((p==1)&(yte==0)).sum()/(yte==0).sum())}
    for an,A in attacks.items(): r['recall_'+an]=float(m.predict(A).mean())
    # chunk max on test legit sample (FPR) and attacks
    lg=Xte[yte==0].sample(3000,random_state=2)
    r['chunkmax_fpr_legit3000']=float((chunk_max(m,lg)>=0.5).mean()); r['plain_fpr_legit3000']=float(m.predict(lg).mean())
    for an,A in attacks.items(): r['chunkmax_recall_'+an]=float((chunk_max(m,A)>=0.5).mean())
    print(name,r,flush=True); res[name]=r
json.dump(res,open('experiments/exp_defense.json','w'),indent=1); print('DONE')
