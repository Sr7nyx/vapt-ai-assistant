"""Synthetic fingerprint: a loop orientation field (Sherlock-Monro) grown into
ridges by iterated oriented filtering (the SFinGe method). No real print is used."""
import numpy as np, cv2, sys
S=1.5; W,H=int(400*S),int(480*S); P=7.4*S   # ridge period, px
rng=np.random.default_rng(int(sys.argv[1]) if len(sys.argv)>1 else 7)
yy,xx=np.mgrid[0:H,0:W].astype(np.float32); X=xx/S; Y=yy/S
def arg(px,py): return np.arctan2(-(Y-py),X-px)
import os
if os.environ.get('LOOP'):
    th=0.5*(arg(206,190)-arg(96,372))
else:
    # whorl: two cores close together, a delta low on each side
    def a2(px,py):  # branch cut pointing down, so the halves meet cleanly
        return np.arctan2(-(Y-py),X-px)
    th=0.5*(a2(196,196)+a2(208,244)-a2(58,392)-a2(352,384))
# arch the ridges over the tip, flatten them at the base
th=th+np.pi/2*0
c2,s2=np.cos(2*th),np.sin(2*th)
def noise(sig,amp):
    n=cv2.GaussianBlur(rng.standard_normal((H,W)).astype(np.float32),(0,0),sig*S); return n/n.std()*amp
dn=noise(38,0.10); th=0.5*np.arctan2(s2,c2)+dn
np.save('th.npy',th)
N=36; r=int(P*1.7); ky,kx=np.mgrid[-r:r+1,-r:r+1].astype(np.float32)
banks=[]
for i in range(N):
    a=np.pi*i/N                       # ridge direction, y up
    d= kx*np.sin(a)+ky*np.cos(a)      # across the ridge
    g=np.exp(-(kx**2+ky**2)/(2*(P*0.52)**2))
    k=g*np.cos(2*np.pi*d/P); k-=g*(k.sum()/g.sum()); k/=np.abs(k).sum(); banks.append(k)
idx=(np.mod(th,np.pi)/np.pi*N); i0=np.floor(idx).astype(int)%N; f=(idx-np.floor(idx)).astype(np.float32); i1=(i0+1)%N
img=np.zeros((H,W),np.float32)
for _ in range(260): img[rng.integers(H),rng.integers(W)]=1
img+=rng.standard_normal((H,W)).astype(np.float32)*0.02
for it in range(70):
    out=np.zeros_like(img)
    for i in range(N):
        m0=(i0==i); m1=(i1==i)
        fl=cv2.filter2D(img,-1,banks[i],borderType=cv2.BORDER_REFLECT)
        out+=fl*(m0*(1-f)+m1*f)
    img=np.tanh(out*6)
o=os.environ.get('O','raw'); np.save(o+'.npy',img); cv2.imwrite(o+'.png',((img+1)*127.5).astype(np.uint8))
