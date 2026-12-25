"""Tính lại các số liệu bổ sung của báo cáo cuối kỳ (Bảng 2.4, 3.5, 4.4, 4.5, 4.8, 4.14 đến 4.22, 4.25).

Huấn luyện lại PITRank-Hybrid, PITRank-GBM và hồi quy logistic (10 seed) trên train với tham số đã khóa,
rồi in kết quả trên validation, test, Tập 2 và Tập 3. Chỉ đọc dữ liệu có sẵn trong repo, không tải mạng.

    python -X utf8 tools/so_lieu_bo_sung.py
"""
import json, os, sys, warnings

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

warnings.filterwarnings('ignore')
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'src', 'final'))
import evaluate_final as E  # noqa: E402
import metrics_final as M   # noqa: E402

pd.set_option('display.width', 250); pd.set_option('display.max_columns', 60)
run = os.path.join(ROOT, 'experiments', 'final_20261206T061148Z')
cfg=json.load(open(run+'/config_final.used.json')); fz=json.load(open(run+'/results/frozen_params.json')); tie=42
df=E.load_panel(run+'/dataset/panel.csv.gz'); df['paper_score']=df['cvss'].fillna(0)/10*df['epss']
sp=E.split_cutoffs(df,cfg); f17=fz['features'];f18=f17+['paper_score']; S0=cfg['model_seeds']
trd=E.cohort(df,'pit',sp['train']); G={k:E.groups_of(E.cohort(df,'pit',sp[k])) for k in('train','validation','test')}
hyb=E.seed_ensemble('GBM',trd,f18,dict(learning_rate=.1,max_depth=2,max_iter=200),cfg,S0)
gbm=E.seed_ensemble('GBM',trd,f17,fz['hyperparameters']['GBM'],cfg,S0); lr=E.seed_ensemble('LR',trd,f17,fz['hyperparameters']['LR'],cfg,S0)
W=fz['weights']; R7=['CVSS','CVSSxEPSS','SH_TIERS','CVSS_EPSS_EXPL_W','EPSS','CVSS_SNAPSHOT','MIDTERM_70_30_SNAPSHOT']
P=['HYBRID','GBM','LR']+R7
def sc(p,g):
    if p=='HYBRID': return E.ens_predict(hyb,g,f18,cfg)
    if p=='GBM': return E.ens_predict(gbm,g,f17,cfg)
    if p=='LR': return E.ens_predict(lr,g,f17,cfg)
    return np.asarray(E.score_policy(g,p,W.get(p,{}),cfg),float)
SC={k:{p:[sc(p,g) for g in G[k]] for p in P} for k in G}
Y={k:[g.y.to_numpy() for g in G[k]] for k in G}; C={k:[g.cve.to_numpy() for g in G[k]] for k in G}
B=[.01,.05,.10]; K=[10,25,50,100]
print('=== tung moc test hits/recall@5')
print(pd.DataFrame({p:[f"{int(M.hits_at_budget(s,y,c,.05,tie).sum())} {M.hits_at_budget(s,y,c,.05,tie).mean():.3f}" for s,y,c in zip(SC['test'][p],Y['test'],C['test'])]+[sum(int(M.hits_at_budget(s,y,c,.05,tie).sum()) for s,y,c in zip(SC['test'][p],Y['test'],C['test']))] for p in P}).T.to_string())
print('=== test tong hop'); r=[]
for p in P:
    a=pd.DataFrame([M.evaluate_scores(s,y,c,B,K,tie) for s,y,c in zip(SC['test'][p],Y['test'],C['test'])]); m=a.mean(); m['sd5']=a['recall@5%'].std(ddof=1); m['wmean']=a['workload50'].mean(); r.append(m.rename(p))
r=pd.DataFrame(r); print(r[[c for c in r if 'recall@' in c or 'precision@' in c or c in('sd5','ap','ndcg@100','workload50','workload50_frac')]].round(4).T.to_string())
print('hits topK',{p:{k:int(sum((M.positive_ranks(s,y,M.tie_keys(c,tie))<k).sum() for s,y,c in zip(SC['test'][p],Y['test'],C['test']))) for k in K} for p in P})
print('=== hoa diem')
for p in P:
    t=pd.DataFrame([M.tie_bounds(s,y,[.05],[10]) for s,y in zip(SC['test'][p],Y['test'])]).mean(); print(p,t[[c for c in t.index if '5%' in c]].round(3).to_dict())
print('=== split recall5')
for p in P: print(p,{k:round(float(np.mean([M.hits_at_budget(s,y,c,.05,tie).mean() for s,y,c in zip(SC[k][p],Y[k],C[k])])),3) for k in G},{k:int(sum(M.hits_at_budget(s,y,c,.05,tie).sum() for s,y,c in zip(SC[k][p],Y[k],C[k]))) for k in G})
print('=== tau')
for p in P:
    tau=np.mean([np.sort(s)[::-1][M.budget_k(len(s),.05)-1] for s in SC['validation'][p]]); s=np.concatenate(SC['test'][p]); y=np.concatenate(Y['test']); f=s>=tau
    tp=(f&(y==1)).sum();fp=(f&(y==0)).sum(); print(p,round(tau,5),round(f.mean(),4),'TP',tp,'FN',92-tp,'FP',fp,'TN',(~f&(y==0)).sum(),round(tp/92,4),round(tp/(tp+fp),5))
print('=== calib/NB'); y=np.concatenate(Y['test'])
for p in('HYBRID','GBM','LR','EPSS'):
    s=np.concatenate(SC['test'][p]); c=M.calibration(s,y)[0]; print(p,c,round(s.mean(),6),{t:round(((s>=t)&(y==1)).mean()-((s>=t)&(y==0)).mean()*t/(1-t),6) for t in(.002,.004,.006,.01,.02)})
print('all',{t:round(y.mean()-(1-y.mean())*t/(1-t),6) for t in(.002,.004,.006,.01,.02)})
print('=== seed test')
for n,ms,f in(('HYBRID',hyb,f18),('GBM',gbm,f17),('LR',lr,f17)):
    a=[]
    for m in ms:
        a.append(pd.DataFrame([M.evaluate_scores(E.ens_predict([m],g,f,cfg),y_,c_,B,K,tie) for g,y_,c_ in zip(G['test'],Y['test'],C['test'])]).mean())
    a=pd.DataFrame(a)[['recall@1%','recall@5%','recall@10%','ap']]; print(n,a.agg(['mean','std','min','max']).round(4).to_string())
print('=== CVSS>=7/9 moc');
for g,s in zip(G['test'],SC['test']['HYBRID']):
    y_=g.y.to_numpy();v=g.cvss.fillna(0).to_numpy(); print(g.cutoff.iloc[0],len(g),y_.sum(),[(round((v>=t).mean(),4),round((v[y_==1]>=t).mean(),4)) for t in(7,9)], 'hyb10',round(M.hits_at_budget(s,y_,g.cve.to_numpy(),.1,tie).mean(),3))
print('=== 3 tap CI')
c180=[c for c in sp['all'] if cfg['sensitivity_180_cutoffs'][0]<=c<=cfg['sensitivity_180_cutoffs'][-1]]
mid=df.loc[(df.panel=='midterm')&(df.kev_before==0)].copy(); cand=pd.read_csv(os.path.join(ROOT, 'experiments', 'final_run', 'candidates.csv'),encoding='utf-8-sig',usecols=['cve','future_kev','kev_before_cutoff'])
mid=mid.merge(cand.loc[cand.kev_before_cutoff==0,['cve','future_kev']],on='cve'); mid['y']=mid.future_kev.astype(int)
for n,gs in(('T2',E.groups_of(E.cohort(df,'pit',c180,label='label_180'))),('T3',[mid])):
    pp=['HYBRID','GBM','LR','CVSS','CVSSxEPSS','EPSS']; ss={p:[sc(p,g) for g in gs] for p in pp}
    bt=M.PairedBootstrap([(g.y.to_numpy(),g.cve.to_numpy()) for g in gs],cfg['bootstrap']['resamples'],cfg['bootstrap']['seed']).run(ss,B,[100],tie)
    for p in pp:
        e=pd.DataFrame([M.evaluate_scores(s,g.y.to_numpy(),g.cve.to_numpy(),B,[100],tie) for s,g in zip(ss[p],gs)]).mean()
        print(n,p,{k:(round(e[k],3),[round(float(x),3) for x in M.ci(bt[p][k])]) for k in('recall@1%','recall@5%','recall@10%','ap')}, 'delta5' ,[round(float(x),3) for x in ((bt['HYBRID']['recall@5%']-bt[p]['recall@5%']).mean(),*M.ci(bt['HYBRID']['recall@5%']-bt[p]['recall@5%']))])
print('=== dac trung test'); t=pd.concat(G['test']); print(t.groupby('y')[f18].agg('mean').T.round(4).to_string()); print(t.groupby('y')[['cvss','epss','epss_pct','age_days','n_refs','paper_score']].quantile([.25,.5,.75]).round(5).to_string()); print('edb>0',(t.edb_before>0).groupby(t.y).mean().to_dict(),'msf>0',(t.msf_before>0).groupby(t.y).mean().to_dict()); print(t.groupby('cvss_version').size().to_dict() if 'cvss_version' in t else list(t.columns))

print('=== ROC AUC va KTC cua cac cach cham co ro ri')
for n,gs in(('T1',G['test']),('T2',E.groups_of(E.cohort(df,'pit',c180,label='label_180'))),('T3',[mid])):
    print(n,{p:round(float(np.mean([roc_auc_score(g.y,sc(p,g)) for g in gs])),4) for p in('HYBRID','GBM','LR','CVSS','CVSSxEPSS','EPSS')}, 'midterm7030',[ (round(float(np.mean([M.hits_at_budget(sc('MIDTERM_70_30_SNAPSHOT',g),g.y.to_numpy(),g.cve.to_numpy(),.05,tie).mean() for g in gs])),3))])
bt=M.PairedBootstrap([(g.y.to_numpy(),g.cve.to_numpy()) for g in G['test']],2000,cfg['bootstrap']['seed']).run({p:[sc(p,g) for g in G['test']] for p in('HYBRID','CVSS_SNAPSHOT','MIDTERM_70_30_SNAPSHOT','CVSSxEPSS')},[.05],[100],tie)
for p in bt: print(p,[round(float(x),3) for x in M.ci(bt[p]['recall@5%'])],[round(float(x),3) for x in M.ci(bt['HYBRID']['recall@5%']-bt[p]['recall@5%'])])
