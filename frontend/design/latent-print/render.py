import numpy as np, cv2, json
from skimage.morphology import skeletonize
from PIL import Image
rng=np.random.default_rng(3); S=1.5
r=np.load('w1.npy').astype(np.float32); h,w=r.shape
K=2; R=cv2.resize(r,(w*K,h*K),interpolation=cv2.INTER_CUBIC); R=cv2.GaussianBlur(R,(0,0),1.6); H,W=R.shape; U=S*K   # px per unit
yy,xx=np.mgrid[0:H,0:W].astype(np.float32); X=xx/U; Y=yy/U
def nz(sig,sc=1):
    q=max(1,int(sig*U/6)); a=rng.standard_normal((H//q+2,W//q+2)).astype(np.float32)
    a=cv2.GaussianBlur(a,(0,0),max(.6,sig*U/q)); a=cv2.resize(a,(W,H),interpolation=cv2.INTER_CUBIC); return (a-a.mean())/a.std()*sc
# fingertip silhouette: round tip, straighter sides, soft base
def edge(X,Y):
    dx=(X-200)/164; dy=np.where(Y<220,(Y-220)/208,(Y-220)/246); p=2.25
    return (np.abs(dx)**p+np.abs(dy)**p)**(1/p)
e=edge(X,Y)+nz(26,.018)+nz(5,.012)
cover=np.clip((1.0-e)/.10,0,1); cover=cover*cover*(3-2*cover)
# pressure: heavier contact on the pad, lighter toward the rim, patchy
press=.90-.55*np.clip(e-.35,0,1)+nz(48,.09)+nz(14,.045)
# ridge width follows pressure
thr=.17-(press-.72)*.75
a=np.clip((R-thr)/.34+.5,0,1)
# pores: tiny voids along the ridge centres
sk=skeletonize(R>0); ys,xs=np.nonzero(sk); sel=rng.random(len(ys))<1/(10.5*U)
pores=np.zeros((H,W),np.float32)
for y,x in zip(ys[sel],xs[sel]): cv2.circle(pores,(int(x),int(y)),int(rng.integers(2,4)),float(rng.uniform(.25,.75)),-1,cv2.LINE_AA)
a*=1-cv2.GaussianBlur(pores,(0,0),.8)
# powder: grain that eats the ridge edges, more where contact was light
grain=nz(.42,1); a*=np.clip(1.02-.17*np.clip(grain,0,3)*(1.5-press),0,1)
a*=np.clip(1.25+nz(3.2,1)*.24-(1-cover)*1.5,0,1)
# two faint creases, as on any finger
for (x0,y0,x1,y1,b) in ((70,330,170,352,10),(236,96,318,128,-8)):
    t=np.linspace(0,1,60); px=x0+(x1-x0)*t; py=y0+(y1-y0)*t+b*np.sin(np.pi*t)+np.cumsum(rng.standard_normal(60))*.25
    m=np.zeros((H,W),np.float32); cv2.polylines(m,[np.stack([px*U,py*U],1).astype(np.int32)],False,1,4,cv2.LINE_AA); a*=1-.8*cv2.GaussianBlur(m,(0,0),1.6)
a=a*cover*np.clip(press*1.06,0,1)
# background powder haze + stray specks
haze=np.clip(.035+nz(30,.014),0,.09)*np.clip((1.10-e)/.35,0,1); spk=(rng.random((H,W))>.9994).astype(np.float32); spk=cv2.GaussianBlur(spk,(0,0),.9)*2.6*np.clip((1.16-e)/.3,0,1)
a=np.clip(np.maximum(a,haze*(1+grain*.35)+spk*.5),0,1)
out=cv2.resize((a*255).astype(np.uint8),(1100,1320),interpolation=cv2.INTER_AREA)
rgba=np.zeros((1320,1100,4),np.uint8); rgba[...,:3]=(233,230,220); rgba[...,3]=out
im=Image.fromarray(rgba); im.save('latent-print.webp',quality=30,alpha_quality=38,method=6,exact=False)
bg=Image.new('RGBA',im.size,(11,13,12,255)); bg.alpha_composite(im); bg.convert('RGB').resize((800,960)).save('look.png')

# --- trace ridges -------------------------------------------------------------
sk=skeletonize(r>0); sk[edge(*np.meshgrid(np.arange(w)/S,np.arange(h)/S))>.985]=False
nb=cv2.filter2D(sk.astype(np.uint8),-1,np.ones((3,3),np.uint8),borderType=cv2.BORDER_CONSTANT)-1
pts=set(zip(*map(lambda v:v.tolist(),np.nonzero(sk)))); N8=[(-1,0),(1,0),(0,-1),(0,1),(-1,-1),(-1,1),(1,-1),(1,1)]
left=set(pts); lines=[]
def walk(p,prev):
    path=[p]
    while True:
        y,x=path[-1]; c=[(y+a,x+b) for a,b in N8 if (y+a,x+b) in left]
        if not c: return path
        if len(path)>=6 or prev is not None:
            q=path[max(0,len(path)-7)] if len(path)>1 else prev; d=(y-q[0],x-q[1]); n=np.hypot(*d) or 1
            c=[(((cy-y)*d[0]+(cx-x)*d[1])/(n*np.hypot(cy-y,cx-x)),(cy,cx)) for cy,cx in c]; s,b=max(c)
            if s<.1: return path
        else: b=c[0]
        left.discard(b); path.append(b)
for start in sorted(pts,key=lambda p:(nb[p]!=1,p)):
    if start not in left: continue
    left.discard(start); f=walk(start,None); b=walk(start,f[min(5,len(f)-1)]) if len(f)>1 else [start]
    L=np.array(b[::-1][:-1]+f,float)[:,::-1]/S
    ln=np.hypot(*np.diff(L,axis=0).T).sum() if len(L)>1 else 0
    if ln<22: continue
    for _ in range(6): L[1:-1]=(L[:-2]+2*L[1:-1]+L[2:])/4
    n=max(3,int(ln/5)); i=np.linspace(0,len(L)-1,n); L=np.stack([np.interp(i,range(len(L)),L[:,j]) for j in (0,1)],1)
    if L[-1,0]<L[0,0]: L=L[::-1]      # so text reads left to right
    lines.append(L)
lines.sort(key=lambda L:np.hypot(L[:,0].mean()-202,L[:,1].mean()-220))
print(len(lines),'ridges', sum(map(len,lines)),'pts')
flat=["".join(("M" if i==0 else "L" if i==1 else " ")+f"{x:.1f} {y:.1f}" for i,(x,y) in enumerate(L)) for L in lines]
lens=[round(float(np.hypot(*np.diff(L,axis=0).T).sum())) for L in lines]
ends=[[round(float(v),1) for v in p] for L in lines for p in (L[0],L[-1]) if edge(np.float32(p[0]),np.float32(p[1]))<.8]
json.dump({"d":flat,"len":lens,"ends":ends},open('ridges.json','w'),separators=(',',':'))
