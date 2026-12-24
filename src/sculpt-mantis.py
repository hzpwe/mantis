# turns the flat mascot into a sculpted head and body made of cubes: assets/mantis.bin
import json,numpy as np,cv2,struct
J=json.load(open('mantis3d.json')); n=1000
def ras(polys):
    m=np.zeros((n,n),np.uint8); cv2.fillPoly(m,[np.round((np.array(p)*[1,-1]+1)/2*n).astype(np.int32) for p in polys],1); return m
B,O,W=[ras(J[k]) for k in('base','olive','white')]
yy,xx=np.mgrid[0:n,0:n]
# eyes: the two small white islands
k,lab,st,ce=cv2.connectedComponentsWithStats(W,connectivity=8)
eyes=np.zeros_like(W)
for i in range(1,k):
    x,y,w,h,a=st[i]
    if 290<y<330 and h<90 and (370<x<390 or 585<x<605): eyes[lab==i]=1
print('eyes px',eyes.sum())
# head: white face, holes closed, a rim of black around it
face=((W==1)&(yy<610)&(xx>280)&(xx<740)&~((yy>505)&(xx>572))&~((yy>430)&(xx<395))).astype(np.uint8)
head=cv2.morphologyEx(cv2.copyMakeBorder(face,60,60,60,60,cv2.BORDER_CONSTANT),cv2.MORPH_CLOSE,cv2.getStructuringElement(cv2.MORPH_ELLIPSE,(75,75)))[60:-60,60:-60]
head=cv2.dilate(head,cv2.getStructuringElement(cv2.MORPH_ELLIPSE,(64,64)))&B
ant=((B==1)&(head==0)&(yy<300)&((yy<230)|(xx<330)|(xx>700))).astype(np.uint8); body=B&(1-head)&(1-ant)
dt=lambda m:cv2.distanceTransform(m,cv2.DIST_L2,5)
dh=dt(head);db=dt(body);da=dt(ant)
z=np.zeros((n,n),np.float32); m=dh/dh.max()
zh=.46*np.sqrt(np.clip(1-(1-np.clip(m*1.25,0,1))**2,0,1))+.15*np.exp(-((xx-517)/52.)**2)*np.clip((yy-210)/130,0,1)*np.clip((620-yy)/60,0,1)
zh+=.05*np.exp(-((yy-250)/60.)**2)*(np.abs(xx-517)>60)          # brow
dark=(head==1)&(W==0)&(dh>22); zh=zh-.085*cv2.GaussianBlur(dark.astype(np.float32),(0,0),5)-.05*cv2.GaussianBlur(eyes.astype(np.float32),(0,0),6)+.20
zb=.05+.30*np.sqrt(np.clip(db/70,0,1))+.10*((O==1)|(W==1))
# the folded front arm lies above the rest
front=((yy>505)&(yy<930)&(xx>380)&(xx<700)&((O==1)|(W==1))).astype(np.float32); zb+=.14*cv2.GaussianBlur(front,(0,0),8)
zb*=np.clip((1010-yy)/120,.25,1)
t=np.clip((300-yy)/290.,0,1); za=.30+.10*np.sqrt(np.clip(da/14,0,1))+.34*t*t
z=np.where(head==1,zh,np.where(ant==1,za,zb)).astype(np.float32); z=cv2.GaussianBlur(z,(0,0),1.2)
def build(limit):
    p=.012
    while True:
        px=p/2*n; c=[]; X=np.arange(px/2,n,px); G={}
        for j,y in enumerate(X):
            for i,x in enumerate(X):
                yi,xi=int(y),int(x); r=slice(max(0,int(y-px/2)),int(y+px/2)+1),slice(max(0,int(x-px/2)),int(x+px/2)+1)
                if B[r].mean()<.5: continue
                w,o,e=W[r].mean(),O[r].mean(),eyes[r].mean()
                pal,em=(4,2.6) if e>.45 else (0,0) if w>.5 else (1,0) if o>.45 else (2,0)
                G[i,j]=[x,y,float(z[r].mean()),pal,em]
        for (i,j),v in G.items():
            nb=[G[q][2] if q in G else None for q in((i+1,j),(i-1,j),(i,j+1),(i,j-1))]; edge=any(q is None for q in nb)
            lo=min([q for q in nb if q is not None]+[v[2]]); dep=max(p*1.1,v[2]-lo+p) if not edge else max(p*1.1,min(v[2]+.10,.42))
            c.append((v[0]/n*2-1,1-v[1]/n*2,v[2]-dep/2,dep/p,v[3],v[4]))
        q=2 if limit>5000 else 3; Q={}
        for (i,j),v in G.items(): Q.setdefault((i//q,j//q),[]).append(v)
        for (i,j),V in Q.items():
            if len(V)<q*q*.6: continue
            c.append((np.mean([v[0] for v in V])/n*2-1,1-np.mean([v[1] for v in V])/n*2,-.10+(.30 if np.mean([v[1] for v in V])<270 and len(V)<=q*q and np.mean([v[2] for v in V])>.45 else 0),-q,2,0))
        if len(c)<=limit: return p,c
        p*=1.02
out=b''
for lim in(8800,3500):
    p,c=build(lim); print(lim,len(c),round(p,4)); out+=struct.pack('<If',len(c),p)
    for x,y,zz,d,pal,em in c: out+=struct.pack('<hhhhBB',int(x*1e4),int(y*1e4),int(zz*1e4),int(d*100),pal,int(em*50))
open('../assets/mantis.bin','wb').write(out); print(len(out))
