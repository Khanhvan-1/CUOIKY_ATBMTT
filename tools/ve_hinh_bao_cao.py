"""Vẽ lại 24 hình của báo cáo cuối kỳ vào bao_cao/hinh (SVG và PNG), từ dữ liệu và kết quả có trong repo.

    python -X utf8 tools/ve_hinh_bao_cao.py
"""
import json, os, sys

import matplotlib as mpl
mpl.use('Agg')
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import shap
from matplotlib.ticker import FuncFormatter as FF

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'src', 'final'))
import evaluate_final as E  # noqa: E402
import metrics_final as M   # noqa: E402

RUN = os.path.join(ROOT, 'experiments', 'final_20261206T061148Z')
KQ = os.path.join(ROOT, 'output', 'ket_qua_hybrid') + os.sep
OUT = os.path.join(ROOT, 'bao_cao', 'hinh')
TEN = {'nam': '1.1', 'quytrinh': '1.2', 'ranhgioi': '2.1', 'luong': '2.2', 'cuaso': '2.3', 'vidu': '2.4', 'moc': '2.5', 'lech': '2.6', 'eda': '2.7', 'sodo': '3.1', 'thamso': '3.2', 'giaothuc': '3.3', 'ketqua': '4.1', 'ngansach': '4.2', 'gain': '4.3', 'hang': '4.4', 'chenh': '4.5', 'batap': '4.6', 'ablation': '4.7', 'shap': '4.8', 'theomoc': '4.9', 'seed': '4.10', 'tincay': '4.11', 'rori': '4.12'}


def chuan_bi():
    """Huấn luyện lại Hybrid và hồi quy logistic trên train, trả về panel, test có điểm và hạng của lượt dương."""
    cfg = json.load(open(os.path.join(RUN, 'config_final.used.json'), encoding='utf-8'))
    fz = json.load(open(os.path.join(RUN, 'results', 'frozen_params.json'), encoding='utf-8'))
    df = E.load_panel(os.path.join(RUN, 'dataset', 'panel.csv.gz'))
    df['paper_score'] = df['cvss'].fillna(0) / 10 * df['epss']
    sp = E.split_cutoffs(df, cfg)
    tr = E.cohort(df, 'pit', sp['train'])
    te = E.groups_of(E.cohort(df, 'pit', sp['test']))
    f17 = fz['features']; f18 = f17 + ['paper_score']
    hyb = E.seed_ensemble('GBM', tr, f18, dict(learning_rate=.1, max_depth=2, max_iter=200), cfg, cfg['model_seeds'])
    lr = E.seed_ensemble('LR', tr, f17, fz['hyperparameters']['LR'], cfg, cfg['model_seeds'])
    t = pd.concat(te)
    t['ph'] = np.concatenate([E.ens_predict(hyb, g, f18, cfg) for g in te])
    t['pl'] = np.concatenate([E.ens_predict(lr, g, f17, cfg) for g in te])
    hang, moc = [], []
    for c, g in t.groupby('cutoff'):
        y = g.y.to_numpy(); k = M.budget_k(len(g), .05); tk = M.tie_keys(g.cve.to_numpy(), 42)
        d = g.loc[y == 1, ['cutoff', 'cve']].copy(); d['k'] = k
        for p, cot in (('HYBRID', 'ph'), ('CVSS', None), ('CVSSxEPSS', None), ('EPSS', None)):
            s = g[cot].to_numpy() if cot else np.asarray(E.score_policy(g, p, {}, cfg), float)
            r = np.empty(len(g), int); r[M.order(s, tk)] = np.arange(1, len(g) + 1)
            d['r_' + p] = r[y == 1]; moc.append(dict(cut=c, p=p, recall=(r[y == 1] <= k).mean()))
        hang.append(d)
    a = df[(df.panel == 'pit') & (df.kev_before == 0)]
    return cfg, a, t, hyb, f18, pd.concat(hang), pd.DataFrame(moc)


cfg, p, test, hyb, f18, hang, moc = chuan_bi()
os.makedirs(OUT, exist_ok=True)
mpl.rcParams.update({'font.family':'serif','font.serif':['Liberation Serif','Times New Roman'],'font.size':11,'svg.fonttype':'path','axes.spines.top':False,'axes.spines.right':False,'axes.axisbelow':True,'axes.grid':True,'grid.color':'#e5e5e5','grid.linewidth':.6})
vn=lambda d:FF(lambda x,p:(f'{x:.{d}f}').replace('.',','))
th=FF(lambda x,p:f'{x:,.0f}'.replace(',','.'))
def save(f,n):
    f.tight_layout()
    [f.savefig(os.path.join(OUT, f'Hinh_{TEN[n]}_{n}.{x}'), dpi=200) for x in ('svg', 'png')]; plt.close(f)
B,O,G,R,K='#1f4e9c','#d9822b','#4a8c4a','#b03030','#7a7a7a'
# 1
f,a=plt.subplots(1,2,figsize=(6.6,2.6)); y=['2023','2024','2025','2026*']
for ax,v,c,t in((a[0],[31520,39384,45311,63170],B,'Số CVE trong feed NVD'),(a[1],[187,186,245,330],R,'Số CVE thêm vào CISA KEV')):
    b=ax.bar(y,v,color=c,width=.6); ax.set_title(t,fontsize=11); ax.yaxis.set_major_formatter(th); ax.grid(axis='x',visible=False)
    ax.bar_label(b,[f'{x:,}'.replace(',','.') for x in v],fontsize=10); ax.margins(y=.15)
save(f,'nam')
c=p.groupby('cutoff').label_90.agg(['size','sum'])
f,a=plt.subplots(2,1,figsize=(6.6,3.9),sharex=True); x=np.arange(20); lab=[s[5:7]+'/'+s[2:4] for s in c.index]
col=[B]*9+['#cccccc']*2+[O]*3+['#cccccc']*2+[G]*4
b=a[0].bar(x,c['size'],color=col); a[0].yaxis.set_major_formatter(th); a[0].set_ylabel('Số ứng viên')
b=a[1].bar(x,c['sum'],color=col); a[1].bar_label(b,fontsize=9); a[1].set_ylabel('Số nhãn dương'); a[1].margins(y=.15)
a[1].set_xticks(x,lab,rotation=45,fontsize=9); a[1].set_xlabel('Mốc cắt T (ngày 01 của tháng/năm)')
for q in a:q.grid(axis='x',visible=False)
a[0].legend([plt.Rectangle((0,0),1,1,color=k) for k in(B,O,G,'#cccccc')],['Train','Validation','Test','Bỏ trống (embargo)'],fontsize=9,frameon=False,loc='upper left'); save(f,'moc')
# 3 vi du thoi gian
f,a=plt.subplots(figsize=(6.6,2.7)); d=pd.to_datetime(['2026-06-01','2026-06-17','2026-07-01','2026-08-01','2026-09-01']); v=[.00041,.00418,.00677,.13309,.13017]
a.plot(d,v,'-o',color=B); k=pd.Timestamp('2026-07-15'); a.axvline(k,color=R,ls='--'); a.text(k-pd.Timedelta(days=1),.105,'Vào CISA KEV\n15/07/2026',color='black',ha='right',fontsize=10)
for i,(q,w) in enumerate(zip(d,v)): a.annotate(f'{w:.5f}'.replace('.',','),(q,w),xytext=(0,7),textcoords='offset points',ha='center',fontsize=10)
a.set_xticks(d,[q.strftime('%d/%m') for q in d]); a.yaxis.set_major_formatter(vn(2)); a.set_ylabel('Điểm EPSS'); a.set_ylim(-.005,.155); a.set_xlabel('Ngày lấy EPSS (năm 2026)'); save(f,'vidu')
# 4 lech
s=p[p.snap_cvss.notna()]; q=(s.cvss.fillna(-1)!=s.snap_cvss).groupby(s.cutoff).mean()*100
f,a=plt.subplots(figsize=(6.6,2.5)); b=a.bar(x,q,color=B); a.bar_label(b,[f'{w:.1f}'.replace('.',',') for w in q],fontsize=8.5); a.set_xticks(x,lab,rotation=45,fontsize=9); a.set_ylabel('% CVE lệch điểm'); a.grid(axis='x',visible=False); a.set_xlabel('Mốc cắt T'); save(f,'lech')
# 5 eda
f,a=plt.subplots(1,3,figsize=(6.8,2.5)); P=p[p.label_90==1];N=p[p.label_90==0]
for ax,fn,bins,t in((a[0],lambda z:z.cvss.dropna(),np.arange(0,10.6,.5),'Điểm CVSS'),(a[1],lambda z:np.log10(z.epss.clip(1e-5)),np.linspace(-5,0,26),'log10(EPSS)'),(a[2],lambda z:z.age_days,np.linspace(0,600,25),'Tuổi CVE (ngày)')):
    ax.hist(fn(N),bins,density=True,color=K,alpha=.55,label='Âm'); ax.hist(fn(P),bins,density=True,histtype='step',lw=1.6,color=R,label='Dương'); ax.set_xlabel(t); ax.tick_params(labelsize=9)
a[0].yaxis.set_major_formatter(vn(1));a[1].yaxis.set_major_formatter(vn(1));a[2].yaxis.set_major_formatter(vn(3)); a[0].set_ylabel('Mật độ'); a[0].legend(fontsize=9,frameon=False); save(f,'eda')
# 6 so do
f,a=plt.subplots(figsize=(6.8,3.5)); a.axis('off'); a.set_xlim(-1,101); a.set_ylim(-2,54)
def box(x,y,w,h,t,fs=9): a.add_patch(plt.Rectangle((x,y),w,h,fc='white',ec='black',lw=.9)); a.text(x+w/2,y+h/2,t,ha='center',va='center',fontsize=fs)
def arr(x1,y1,x2,y2): a.annotate('',(x2,y2),(x1,y1),arrowprops=dict(arrowstyle='-|>',color='black',lw=.8))
for i,t in enumerate(['Lịch sử NVD (sự kiện < T)','EPSS ngày T','Exploit-DB, Metasploit (< T)','CISA KEV (dateAdded)']):
    yy=43-i*12; box(0,yy,23,8,t,8.5); arr(23,yy+4,28,29)
box(28,20,15,18,'Dựng trạng thái\ntừng CVE\ntại mốc T'); arr(43,29,47,29)
box(47,8,21,42,'18 đặc trưng\n\n8 CVSS\n3 EPSS\n3 bằng chứng\nkhai thác\n3 thông tin chung\n1 điểm bài báo\n(CVSS/10 × EPSS)'); arr(68,29,72,29)
box(72,20,14,18,'Gradient\nboosting\n10 seed, lấy\ntrung bình'); arr(86,29,89,29)
box(89,20,11,18,'Xếp hạng,\nchọn 5%\nđầu')
box(66,-1,34,6,'Tham số chọn trên validation rồi khóa',8.5); arr(79,5,79,20); save(f,'sodo')
# 7 ket qua
n=['PITRank-Hybrid','PITRank-GBM','Hồi quy logistic','CVSS','CVSS×EPSS (bài báo)','Luật tầng','CVSS+EPSS+Exploit','EPSS']
v=np.array([.524,.508,.479,.408,.362,.351,.333,.323]);lo=[.419,.406,.383,.309,.270,.259,.245,.232];hi=[.623,.607,.580,.512,.466,.450,.429,.424]
f,a=plt.subplots(figsize=(6.6,3)); yy=np.arange(8)[::-1]; a.barh(yy,v,color=[B]+['#9db4d6']*7,xerr=[v-lo,np.array(hi)-v],error_kw=dict(lw=.9,capsize=3)); a.set_yticks(yy,n); a.grid(axis='y',visible=False)
for q,w,h in zip(yy,v,hi): a.text(h+.012,q,f'{w:.3f}'.replace('.',','),va='center',fontsize=10)
a.xaxis.set_major_formatter(vn(1)); a.set_xlim(0,.72); a.set_xlabel('Recall@5% trên tập test (thanh sai số: KTC 95%)'); save(f,'ketqua')
# 8 duong ngan sach
h=pd.read_csv(KQ+'hybrid_recall_1_10.csv'); h=h[h.split=='test'].set_index('policy')
S=[('HYBRID','PITRank-Hybrid',B,'-o'),('LR','Hồi quy logistic',G,'-^'),('CVSS','CVSS',K,'-s'),('CVSSxEPSS','CVSS×EPSS (bài báo)',R,'-D'),('EPSS','EPSS',O,'-v')]
f,a=plt.subplots(figsize=(6.6,3))
for k,l,cc,m in S: a.plot(range(1,11),h.loc[k,[f'recall@{i}%' for i in range(1,11)]],m,color=cc,label=l,ms=4,lw=1.4)
a.axvline(5,color='black',lw=.8,ls=':'); a.set_xticks(range(1,11)); a.yaxis.set_major_formatter(vn(1)); a.set_xlabel('Ngân sách b (% ứng viên được vá)'); a.set_ylabel('Recall@b (test)'); a.legend(fontsize=9,frameon=False); save(f,'ngansach')
# 9 moc
d=moc.pivot(index='cut',columns='p',values='recall'); f,a=plt.subplots(figsize=(6.6,2.7))
S2=[S[0],S[2],S[3],S[4]]
for i,(k,l,cc,m) in enumerate(S2):
    b=a.bar(np.arange(4)+(i-1.5)*.2,d[k],.19,color=cc,label=l); a.bar_label(b,[f'{w:.2f}'.replace('.',',') for w in d[k]],fontsize=8.5)
a.set_xticks(range(4),['01/06/2026','01/07/2026','01/08/2026','01/09/2026']); a.grid(axis='x',visible=False); a.yaxis.set_major_formatter(vn(1)); a.set_ylabel('Recall@5%'); a.set_ylim(0,.85); a.legend(fontsize=9,frameon=False,ncol=4,loc='upper center'); save(f,'theomoc')
# 10 ba tap
d=pd.read_csv(KQ+'kiem_thu_3_tap_ket_qua.csv').pivot(index='tap',columns='policy',values='recall5'); f,a=plt.subplots(figsize=(6.6,2.7))
for i,(k,l,cc,m) in enumerate(S2):
    b=a.bar(np.arange(3)+(i-1.5)*.2,d[k],.19,color=cc,label=l); a.bar_label(b,[f'{w:.3f}'.replace('.',',') for w in d[k]],fontsize=8.5)
a.set_xticks(range(3),['Tập 1 (nhãn 90 ngày)','Tập 2 (nhãn 180 ngày)','Tập 3 (bộ giữa kỳ)']); a.grid(axis='x',visible=False); a.yaxis.set_major_formatter(vn(1)); a.set_ylabel('Recall@5%'); a.set_ylim(0,.88); a.legend(fontsize=9,frameon=False,ncol=2,loc='upper left'); save(f,'batap')
# 11 tin cay
t = test
f,a=plt.subplots(figsize=(4.6,3.5)); r=[]
for k,l,cc,m in(('ph','PITRank-Hybrid',B,'-o'),('pl','Hồi quy logistic',G,'-^'),('epss','EPSS',O,'-v')):
    z=t[k].to_numpy(); g=np.argsort(np.argsort(z,kind='stable'),kind='stable')*10//len(z); u=pd.DataFrame(dict(g=g,p=z,y=t.y.to_numpy())).groupby('g').agg(p=('p','mean'),y=('y','mean'),n=('y','sum')); r.append((l,u)); w=u[u.y>0]; a.plot(w.p,w.y,m,color=cc,label=l,ms=4)
a.plot([1e-5,.1],[1e-5,.1],'k--',lw=.8,label='Khớp hoàn toàn'); a.set_xscale('log');a.set_yscale('log'); a.set_xlabel('Xác suất dự đoán trung bình của nhóm'); a.set_ylabel('Tỉ lệ vào KEV thật'); a.legend(fontsize=9,frameon=False); save(f,'tincay')
# 12 shap Hybrid
po=t[t.y==1]; ne=t[t.y==0].sample(3000,random_state=0); X=E.features(pd.concat([po,ne]),f18)
sv=np.asarray(shap.TreeExplainer(hyb[0]).shap_values(X)); I=pd.DataFrame(dict(f=f18,m=np.abs(sv).mean(0),pos=sv[:len(po)].mean(0))).sort_values('m',ascending=False)
f,a=plt.subplots(figsize=(6.6,3.6)); J=I[::-1]; J=J[J.m>1e-6]; b=a.barh(J.f,J.m,color=B); a.bar_label(b,[f'{w:.3f}'.replace('.',',') for w in J.m],fontsize=8.5,padding=2); a.tick_params(axis='y',labelsize=9); a.xaxis.set_major_formatter(vn(1)); a.grid(axis='y',visible=False); a.set_xlabel('Trung bình |SHAP| (mô hình PITRank-Hybrid, seed 0)'); a.margins(x=.1); save(f,'shap')
c1=lambda w,d=3:f'{w:.{d}f}'.replace('.',',').replace('-','−')
def diag(w,h,X,Y):
    f,a=plt.subplots(figsize=(w,h)); a.axis('off'); a.set_xlim(-1,X+1); a.set_ylim(-1,Y+1); return f,a
def bx(a,x,y,w,h,s,fs=9,**k): a.add_patch(plt.Rectangle((x,y),w,h,fc='white',ec='black',lw=.9,**k)); a.text(x+w/2,y+h/2,s,ha='center',va='center',fontsize=fs,linespacing=1.25)
def ar(a,*p):
    for (x1,y1),(x2,y2) in zip(p[:-2],p[1:-1]): a.plot([x1,x2],[y1,y2],color='black',lw=.8)
    a.annotate('',p[-1],p[-2],arrowprops=dict(arrowstyle='-|>',color='black',lw=.8,shrinkA=0,shrinkB=0))
# D1 quy trinh bai bao / DT137
f,a=diag(6.8,2.7,100,40)
for y,l,s in((22,'Bài báo [1]',['Domain, IP của\n3.095 county','Censys, Shodan:\nphần mềm\nđang chạy','CPE rồi tra\nCVE trên NVD','CVSS trung bình\n× EPSS\ntrung bình','Điểm rủi ro\ntừng county']),(2,'DT137',['Lịch sử NVD,\nEPSS, exploit\ncông khai','Dựng lại CVE\ntại 20 mốc\nthời gian','18 đặc trưng,\ncó điểm\nCVSS × EPSS','Học từ nhãn\nCISA KEV\n90 ngày','Danh sách CVE\nnên vá trước'])):
    a.text(0,y+14.5,l,fontsize=10,weight='bold')
    for i,z in enumerate(s):
        bx(a,i*20.6,y,17.4,13,z,8.8)
        if i: ar(a,(i*20.6-3.2,y+6.5),(i*20.6,y+6.5))
save(f,'quytrinh')
# D2 ranh gioi tin cay
f,a=diag(6.8,2.8,100,44)
a.add_patch(plt.Rectangle((0,0),27,41,fc='none',ec='black',lw=.8,ls='--')); a.text(13.5,37.5,'Vùng không tin cậy',ha='center',va='center',fontsize=9.5,weight='bold')
a.add_patch(plt.Rectangle((33,0),67,41,fc='none',ec='black',lw=.8,ls='--')); a.text(66.5,37.5,'Vùng tin cậy (máy chạy thực nghiệm, offline)',ha='center',va='center',fontsize=9.5,weight='bold')
for i,z in enumerate(['NVD, lịch sử NVD','EPSS (FIRST)','CISA KEV','Exploit-DB, Metasploit']): bx(a,2,27-i*8.3,23,6.5,z,8.8)
bx(a,36,8,18,20,'Kiểm tra đầu vào:\nSHA-256,\nđịnh dạng mã CVE,\ngiá trị NaN',8.8); ar(a,(27,18),(36,18))
bx(a,60,19,16,12,'Dựng dữ liệu\nvà xếp hạng',8.8); bx(a,60,3,16,10,'Dừng chương\ntrình, báo lỗi',8.8); bx(a,82,19,16,12,'Danh sách\nưu tiên vá',8.8)
ar(a,(54,24),(60,24)); a.text(57,26,'đạt',ha='center',fontsize=8.5); ar(a,(54,10),(60,10)); a.text(57,5.2,'không\nđạt',ha='center',fontsize=8.5,va='center'); ar(a,(76,25),(82,25)); save(f,'ranhgioi')
# D3 truc thoi gian
f,a=diag(6.8,2.35,100,34); d=lambda s:5+90*(pd.Timestamp(s)-pd.Timestamp('2026-04-01')).days/(pd.Timestamp('2026-09-15')-pd.Timestamp('2026-04-01')).days
ar(a,(0,14),(100,14)); T0,T9,KV=d('2026-06-01'),d('2026-08-30'),d('2026-07-15')
a.add_patch(plt.Rectangle((T0,14),T9-T0,7,fc='#dddddd',ec='none')); a.text((T0+T9)/2,17.5,'Cửa sổ nhãn 90 ngày',ha='center',va='center',fontsize=9)
a.text(T0/2,17.5,'Chỉ dùng sự kiện\ntrước T',ha='center',va='center',fontsize=9); a.text((T9+100)/2,17.5,'Ngoài\ncửa sổ',ha='center',va='center',fontsize=9)
for x,s in((T0,'T = 01/06/2026'),(T9,'T + 90 ngày = 30/08/2026')): a.plot([x,x],[11,24],color='black',lw=1); a.text(x,25,s,ha='center',va='bottom',fontsize=9)
a.plot([KV],[14],'o',color='black',ms=5); a.annotate('CVE-2026-46817 vào KEV ngày 15/07/2026\n(44 ngày sau T, nên y = 1)',(KV,13),(KV,3),ha='center',va='center',fontsize=9,arrowprops=dict(arrowstyle='-|>',lw=.8))
a.text(T0/2,5,'CVSS, EPSS, tham chiếu,\nmã khai thác tại T',ha='center',va='center',fontsize=9); save(f,'cuaso')
# D4 luong du lieu
f,a=diag(6.8,3.3,100,54)
bx(a,0,40,27,12,'1.186.999 sự kiện\nlịch sử NVD (241 trang)'); bx(a,36,40,28,12,'647.978 sự kiện\ncủa CVE trong phạm vi'); bx(a,73,40,27,12,'160.041 CVE\nnhận từ 01/01/2025')
ar(a,(27,46),(36,46)); ar(a,(64,46),(73,46)); bx(a,0,22,27,11,'539.021 sự kiện ngoài\nphạm vi: bỏ qua',8.8); ar(a,(13.5,40),(13.5,33))
bx(a,73,22,27,11,'Chụp trạng thái tại 20 mốc,\nghép EPSS và exploit',8.5); ar(a,(86.5,40),(86.5,33))
bx(a,36,22,28,11,'Loại: đã hủy, thiếu EPSS,\nđã ở KEV trước T',8.8); ar(a,(73,27.5),(64,27.5))
for x,n in((0,'Train: 9 mốc\n177.289 dòng, 86 dương'),(36,'Validation: 3 mốc\n157.240 dòng, 75 dương'),(73,'Test: 4 mốc\n358.813 dòng, 92 dương')): bx(a,x,0,27 if x!=36 else 28,11,n)
ar(a,(86.5,22),(86.5,17),(86.5,11)); a.plot([13.5,86.5],[17,17],color='black',lw=.8); ar(a,(50,17),(50,11)); ar(a,(13.5,17),(13.5,11)); a.text(32,18.3,'4 mốc còn lại bỏ trống (embargo)',ha='center',fontsize=8.5); save(f,'luong')
# D5 giao thuc
f,a=diag(6.8,2.9,100,46)
bx(a,0,30,20,14,'Train\n02–10/2025\n86 lượt dương'); bx(a,27,30,20,14,'Huấn luyện\n12 cấu hình\n× 3 seed'); bx(a,54,30,20,14,'Validation\n01–03/2026\n75 lượt dương'); bx(a,81,30,19,14,'Chọn cấu hình\nRecall@5% cao\nnhất, rồi khóa')
for x in(20,47,74): ar(a,(x,37),(x+7,37))
bx(a,75,10,25,12,'Huấn luyện lại 10 seed\ntrên train, lấy trung bình',8.8); ar(a,(90.5,30),(90.5,22))
for i,z in enumerate(['Tập 1: nhãn 90 ngày','Tập 2: nhãn 180 ngày','Tập 3: bộ giữa kỳ']): bx(a,38,19-i*8.5,28,6.8,z,8.8); ar(a,(75,16),(70.5,16),(70.5,22.4-i*8.5),(66,22.4-i*8.5))
bx(a,0,6,28,16,'Recall@5%, bootstrap,\nMcNemar, Holm,\nhiệu chuẩn, SHAP',8.8)
for i in range(3): ar(a,(38,22.4-i*8.5),(33,22.4-i*8.5),(33,14),(28,14))
save(f,'giaothuc')
# C tham so
f,a=plt.subplots(1,3,figsize=(6.9,2.5),sharey=True,gridspec_kw=dict(width_ratios=[1.3,1,1]))
for (lr,v,m,cc) in((.03,[.439,.414,.402,.414],'-s',K),(.05,[.428,.414,.410,.417],'-^',O),(.10,[.457,.409,.417,.373],'-o',B)): a[0].plot(range(4),v,m,color=cc,ms=4,lw=1.3,label=f'tốc độ {lr:.2f}'.replace('.',','))
a[0].set_xticks(range(4),[2,3,4,6]); a[0].set_xlabel('Độ sâu cây (Hybrid)'); a[0].legend(fontsize=8,frameon=False,loc='lower left'); a[0].set_ylabel('Recall@5% validation')
a[1].plot(range(4),[.398,.410,.414,.405],'-o',color=B,ms=4,lw=1.3); a[1].set_xticks(range(4),[100,200,300,400]); a[1].set_xlabel('Số cây (GBM)')
a[2].plot(range(5),[.425,.420,.410,.402,.414],'-o',color=B,ms=4,lw=1.3); a[2].set_xticks(range(5),['5%','10%','20%','50%','100%'],fontsize=9); a[2].set_xlabel('Tỉ lệ giữ lượt âm (GBM)'); a[0].yaxis.set_major_formatter(vn(2)); a[0].set_ylim(.34,.48); save(f,'thamso')
# C hang 92 luot
q=hang; q['a']=q.r_HYBRID/(q.k/.05)*100; q['b']=q.r_CVSSxEPSS/(q.k/.05)*100; h=q.r_HYBRID<=q.k; b=q.r_CVSSxEPSS<=q.k
S=[(h&b,'Cả hai bắt được',K,'o'),(h&~b,'Chỉ Hybrid',B,'^'),(~h&b,'Chỉ bài báo',R,'s'),(~h&~b,'Cả hai bỏ sót','#bbbbbb','x')]
f,a=plt.subplots(figsize=(5.4,3.5))
for m,l,cc,mk in S: a.scatter(q.a[m],q.b[m],color=cc,marker=mk,s=22,label=f'{l} ({m.sum()})')
a.axvline(5,color='black',lw=.8,ls=':'); a.axhline(5,color='black',lw=.8,ls=':'); a.set_xscale('log'); a.set_yscale('log'); fm=FF(lambda x,p:f'{x:g}'.replace('.',',')+'%')
a.xaxis.set_major_formatter(fm); a.yaxis.set_major_formatter(fm); a.set_xlabel('Vị trí trong danh sách của PITRank-Hybrid'); a.set_ylabel('Vị trí theo CVSS×EPSS'); a.legend(fontsize=8.5,frameon=False,loc='center left',bbox_to_anchor=(1,.5)); save(f,'hang')
# C chenh
f,a=plt.subplots(figsize=(6.6,2.3)); n=['EPSS','CVSS×EPSS (bài báo)','CVSS','Hồi quy logistic','PITRank-GBM']; m=[.197,.157,.112,.040,.014];lo=[.093,.052,-.010,-.050,-.039];hi=[.302,.263,.229,.130,.066]
for i in range(5): y=4-i; a.plot([lo[i],hi[i]],[y,y],color=B,lw=1.6); a.plot(m[i],y,'o',color=B,ms=5); a.text(hi[i]+.008,y,'+'+c1(m[i]),va='center',fontsize=9.5)
a.axvline(0,color='black',lw=.9); a.set_yticks(range(5),n[::-1]); a.set_ylim(-.6,4.6); a.set_xlim(-.08,.36); a.grid(axis='y',visible=False); a.xaxis.set_major_formatter(FF(lambda x,p:c1(x,2))); a.set_xlabel('Chênh lệch Recall@5% của Hybrid so với từng đối thủ [KTC 95%]'); save(f,'chenh')
# C gain
t['cx']=t.paper_score; f,a=plt.subplots(figsize=(6.6,3.1)); xs=np.r_[.0025,np.arange(.005,1.0001,.005)]
for k,l,cc in(('ph','PITRank-Hybrid',B),('cvss','CVSS',K),('cx','CVSS×EPSS (bài báo)',R),('epss','EPSS',O)):
    r=[]
    for _,z in t.groupby('cutoff'):
        rk=np.sort(M.positive_ranks(z[k].fillna(0).to_numpy(),z.y.to_numpy(),M.tie_keys(z.cve.to_numpy(),42))); r.append([(rk<M.budget_k(len(z),b)).mean() for b in xs])
    r=np.mean(r,0); a.plot(np.r_[0,xs]*100,np.r_[0,r],color=cc,lw=1.5,label=l)
a.plot([0,100],[0,1],'k--',lw=.8,label='Chọn ngẫu nhiên'); a.plot([9.5],[.564],'D',color='black',ms=5); a.annotate('Vá CVSS ≥ 9',(9.5,.564),(16,.365),fontsize=9,arrowprops=dict(arrowstyle='-',lw=.6)); a.plot([45.4],[.867],'D',color='black',ms=5); a.annotate('Vá CVSS ≥ 7',(45.4,.867),(49,.655),fontsize=9,arrowprops=dict(arrowstyle='-',lw=.6))
a.yaxis.set_major_formatter(vn(1)); a.set_xlabel('% danh sách phải vá'); a.set_ylabel('Recall (test)'); a.legend(fontsize=8.5,frameon=False,loc='lower right'); save(f,'gain')
# C ablation
f,a=plt.subplots(figsize=(6.6,2.5)); n=['Đủ 18 đặc trưng','Bỏ nhóm CVSS','Bỏ nhóm EPSS','Bỏ nhóm khai thác','Bỏ nhóm thông tin chung','Bỏ điểm bài báo']; vv=[.427,.446,.471,.443,.349,.430]; vt=[.524,.363,.544,.533,.358,.524]; y=np.arange(6)[::-1]
for v,o,cc,l in((vt,.19,B,'Test'),(vv,-.19,'#b9b9b9','Validation')): b=a.barh(y+o,v,.36,color=cc,label=l); a.bar_label(b,[c1(w) for w in v],fontsize=8.5,padding=2)
a.set_yticks(y,n); a.grid(axis='y',visible=False); a.set_xlim(0,.85); a.xaxis.set_major_formatter(vn(1)); a.set_xlabel('Recall@5%'); a.legend(fontsize=9,frameon=False,loc='center right'); save(f,'ablation')
# C seed
gs=E.groups_of(t)
hs=[np.mean([M.hits_at_budget(E.ens_predict([m],g,f18,cfg),g.y.to_numpy(),g.cve.to_numpy(),.05,42).mean() for g in gs]) for m in hyb]
f,a=plt.subplots(figsize=(6.6,2.2)); a.bar(range(10),hs,color='#9db4d6',width=.6); [a.text(i,.04,c1(w),ha='center',fontsize=9) for i,w in enumerate(hs)]; a.set_xlim(-.6,9.6); a.axhline(.524,color=B,lw=1.2); a.text(9.75,.524,'Gộp 10 seed:\n0,524',fontsize=8.5,va='center'); a.axhline(.362,color=R,lw=1.2,ls='--'); a.text(9.75,.362,'Bài báo:\n0,362',fontsize=8.5,va='center')
a.set_xticks(range(10)); a.set_xlabel('Seed'); a.set_ylabel('Recall@5% (test)'); a.set_ylim(0,.65); a.yaxis.set_major_formatter(vn(1)); a.grid(axis='x',visible=False); save(f,'seed')
# C ro ri
f,a=plt.subplots(figsize=(6.6,2)); n=['Đúng thời điểm, mọi nguồn','Bản NVD tải muộn (rò rỉ)','Đúng thời điểm, chỉ NVD chấm','Đúng thời điểm, chỉ CVSS 3.x']; v=[.408,.464,.097,.414]; b=a.barh(range(4)[::-1],v,color=[B,R,'#9db4d6','#9db4d6'],height=.6); a.bar_label(b,[c1(w) for w in v],fontsize=9.5,padding=3); a.set_yticks(range(4)[::-1],n); a.grid(axis='y',visible=False); a.set_xlim(0,.55); a.xaxis.set_major_formatter(vn(1)); a.set_xlabel('Recall@5% của cách chấm chỉ dùng CVSS (test)'); save(f,'rori')
