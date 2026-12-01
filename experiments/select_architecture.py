# Exploratory experiment used during model selection (run from the project root: python experiments/select_architecture.py).
# Results are summarised in reports/tables/model_selection_experiment.csv and experiments/defence_results.json.
import time, pandas as pd, numpy as np, re, random, json, sys
import os; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from src.data_loader import load_clean
from src.threat_analysis import get_features
from src.features import normalize_text, security_feature_frame, FEATURE_NAMES
from src import models
from sklearn.pipeline import Pipeline
from sklearn.compose import ColumnTransformer
from sklearn.linear_model import LogisticRegression, SGDClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import f1_score, roc_auc_score, recall_score, precision_score
df=load_clean(); F=get_features(df)
df['text_norm']=[normalize_text(s,b) for s,b in zip(df.subject,df.body)]; df['text_char']=df.text_norm.str[:1500]
X=pd.concat([df[['subject','body','text_norm','text_char','source']],F],axis=1); y=df.label.values
def lr_word_sec():
    return Pipeline([("cols", ColumnTransformer([("word", models.word_tfidf(), "text_norm"),("sec", models.security_block(), FEATURE_NAMES)])),
                     ("clf", LogisticRegression(C=8.0, solver="liblinear", max_iter=3000))])
V={'A_lr_word':models.build_logreg_text,'B_svm_word':models.build_linear_svm,'C_lr_word_sec':lr_word_sec,'D_hybrid_char':models.build_hybrid_char,'NB':models.build_naive_bayes,'RF_sec':models.build_random_forest}
res=[]
rng=random.Random(0)
def obf(text):
    def w(m):
        x=m.group(0)
        if len(x)>=5 and rng.random()<0.5:
            i=rng.randrange(1,len(x)-1); return x[:i]+rng.choice(['.','-','*',' '])+x[i:]
        return x
    return re.sub(r'[A-Za-z]{5,}',w,text)
def prep(a):
    a['text_norm']=[normalize_text(s,b) for s,b in zip(a.subject,a.body)]; a['text_char']=a.text_norm.str[:1500]
    a[FEATURE_NAMES]=security_feature_frame(a).values; return a
Xtr,Xte,ytr,yte=train_test_split(X,y,test_size=0.2,stratify=df.source+df.label.astype(str),random_state=42)
ph=Xte[yte==1].sample(2000,random_state=1).copy()
adv1=ph.copy(); adv1['body']=adv1.body.map(obf); adv1['subject']=adv1.subject.map(obf); adv1=prep(adv1)
legit_txt=Xtr[ytr==0].sample(2000,random_state=5).body.str[:600].values
adv2=ph.copy(); adv2['body']=adv2.body+"\n\n"+legit_txt; adv2=prep(adv2)
for name,b in V.items():
    t=time.time(); m=b().fit(Xtr,ytr); fit=time.time()-t
    r={'model':name,'fit_s':round(fit),'f1':f1_score(yte,m.predict(Xte)),'recall_clean':m.predict(ph).mean(),'recall_obfuscation':m.predict(adv1).mean(),'recall_goodword':m.predict(adv2).mean()}
    print(r,flush=True); res.append(r)
# LOCO
for name in ['A_lr_word','B_svm_word','C_lr_word_sec','D_hybrid_char','NB','RF_sec']:
    for src in ['CEAS_08','Enron','SpamAssassin','Ling','Nazario','Nigerian_Fraud']:
        tr=X.source!=src; m=V[name]().fit(X[tr],y[tr]); p=m.predict(X[~tr]); yt=y[~tr]
        r={'model':name,'heldout':src,'recall':recall_score(yt,p) if yt.sum() else None,'fpr':float(((p==1)&(yt==0)).sum()/max((yt==0).sum(),1)) if (yt==0).sum() else None,'f1':f1_score(yt,p) if (yt==0).sum() else None}
        print(r,flush=True); res.append(r)
json.dump(res,open('experiments/exp_select.json','w'),indent=1)
print('DONE')
