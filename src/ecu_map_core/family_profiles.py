"""Learn explicit count/axis-edge profiles from reviewed local inline layouts."""
from collections import defaultdict
import numpy as np
from .context_transfer import _segments,mapped_digest,_WIDTH as WIDTH
from .family_intelligence import _read,_numeric


def _spans(fields):
    cells={}
    for pos,b in fields:
        for i,v in enumerate(b,pos):
            if i in cells and cells[i]!=v:raise ValueError('incompatible profile bytes')
            cells[i]=v
    out=[]
    for i,v in sorted(cells.items()):
        if out and i==out[-1][0]+len(out[-1][1]):out[-1][1].append(v)
        else:out.append((i,bytearray([v])))
    return tuple((i,bytes(b)) for i,b in out)


def fit_family_profiles(segments,definitions,*,max_profiles=10000,min_support=1):
    """Use reviewed count fields and exact endpoint bytes, never payloads/names/addresses."""
    src=_segments(segments);bases=[p for p,_ in src]
    if definitions.get('address_kind')!='mapped_addresses' or definitions.get('image_sha256')!=mapped_digest(src):raise ValueError('source image mismatch')
    if type(max_profiles) is not int or not 1<=max_profiles<=10000 or type(min_support) is not int or not 1<=min_support<=100:raise ValueError('invalid profile limits')
    groups={};skips=defaultdict(int);seen=set()
    for i,r in enumerate(definitions['candidates']):
        if i>=10000:raise ValueError('record limit exceeded')
        try:
            if r.get('reviewed') is not True or r.get('packed') is not True:raise ValueError('unreviewed')
            start=r['record_start'];at=r['address'];ny,nx=r['shape'];kind=r['datatype'];bo=r['byte_order'];axes=r['axes'];count_fields=r['count_fields'];p=at-start
            if any(type(n) is not int for n in (start,at,ny,nx)) or not 0<=start<at or not 1<=p<=16384 or not 1<=nx<=1024 or not 1<=ny<=1024 or nx*ny>65536 or kind not in WIDTH or bo not in ('little','big','not_applicable') or (WIDTH[kind]==1)!=(bo=='not_applicable') or len(axes) not in (1,2) or (len(axes)==1 and ny!=1) or len(count_fields)!=len(axes):raise ValueError('invalid layout')
            full=_read(src,bases,start,p+nx*ny*WIDTH[kind]);fields=[];axis_specs=[];dims=[]
            for off,typ,order,n in count_fields:
                if type(off) is not int or type(n) is not int or typ not in WIDTH or typ=='float32' or order not in ('little','big','not_applicable') or (WIDTH[typ]==1)!=(order=='not_applicable') or not 0<=off<=p-WIDTH[typ]:raise ValueError('invalid count')
                b=full[off:off+WIDTH[typ]];v=_numeric(b,typ,order)
                if v is None or v[0]!=n:raise ValueError('count mismatch')
                dims.append(n);fields.append((off,b))
            if sorted(dims)!=sorted([a['count'] for a in axes]):raise ValueError('count dimensions')
            for j,a in enumerate(axes):
                off=a['address']-start;n=a['count'];typ=a['datatype'];order=a['byte_order'];w=WIDTH[typ]
                if type(off) is not int or type(n) is not int or n!=(nx if j==0 else ny) or order not in ('little','big','not_applicable') or (w==1)!=(order=='not_applicable') or not 0<=off<=p-n*w:raise ValueError('invalid axis')
                raw=full[off:off+n*w];v=_numeric(raw,typ,order)
                if v is None:raise ValueError('nonfinite axis')
                d=np.diff(v);direction=0 if (d==0).all() else 1 if (d>=0).all() else -1 if (d<=0).all() else None
                if direction is None:raise ValueError('nonmonotone axis')
                fields.append((off,raw[:w]));fields.append((off+(n-1)*w,raw[-w:]));axis_specs.append((off,n,typ,order,direction))
            spans=_spans(fields);anchor=max(spans,key=lambda t:(len(t[1]),len(set(t[1]))))
            if len(anchor[1])<2 or len(set(b''.join(b for _,b in spans)))<3:raise ValueError('uninformative edges')
            k=(tuple(r['shape']),kind,bo,p,tuple(axis_specs),spans)
            if (start,k) in seen:continue
            seen.add((start,k));groups[k]=groups.get(k,0)+1
            if len(groups)>max_profiles:raise ValueError('profile budget exceeded')
        except (KeyError,IndexError,TypeError):
            skips['invalid metadata']+=1
        except ValueError as e:
            if str(e)=='profile budget exceeded':raise
            skips[str(e)]+=1
    profiles=[]
    for (shape,kind,bo,p,ax,spans),n in groups.items():
        if n>=min_support:profiles.append({'shape':list(shape),'datatype':kind,'byte_order':bo,'payload_offset':p,'axes':[list(a) for a in ax],'constraints':[[o,b.hex()] for o,b in spans],'support':n})
    return {'schema_version':1,'backend':'family_edge_profiles','profiles':profiles,'skipped':dict(skips),'verified_function':False}


def scan_family_profiles(segments,model,*,max_checks=100000000,max_candidates=200000,max_scan_bytes=2**36):
    """Search unseen images for learned count/edge patterns, keeping typed alternatives."""
    original=_segments(segments)
    if model.get('schema_version')!=1 or model.get('backend')!='family_edge_profiles' or not isinstance(model.get('profiles'),list) or len(model['profiles'])>10000 or type(max_checks) is not int or not 1<=max_checks<=200000000 or type(max_candidates) is not int or not 1<=max_candidates<=200000 or type(max_scan_bytes) is not int or not 1<=max_scan_bytes<=2**40:raise ValueError('invalid scan settings')
    groups=defaultdict(list)
    for r in model['profiles']:
        ny,nx=r['shape'];kind=r['datatype'];bo=r['byte_order'];p=r['payload_offset'];ax=r['axes'];support=r['support']
        if any(type(n) is not int for n in (ny,nx,p,support)) or not 1<=nx<=1024 or not 1<=ny<=1024 or nx*ny>65536 or not 1<=p<=16384 or kind not in WIDTH or bo not in ('little','big','not_applicable') or (WIDTH[kind]==1)!=(bo=='not_applicable') or support<1 or len(ax) not in (1,2) or (len(ax)==1 and ny!=1) or not 1<=len(r['constraints'])<=12:raise ValueError('invalid profile')
        spans=[]
        for o,h in r['constraints']:
            b=bytes.fromhex(h)
            if type(o) is not int or not b or len(b)>64 or not 0<=o<=p-len(b):raise ValueError('invalid profile constraint')
            spans.append((o,b))
        for j,(o,n,t,b,d) in enumerate(ax):
            if type(o) is not int or type(n) is not int or n!=(nx if j==0 else ny) or t not in WIDTH or b not in ('little','big','not_applicable') or (WIDTH[t]==1)!=(b=='not_applicable') or type(d) is not int or d not in (-1,0,1) or not 0<=o<=p-n*WIDTH[t]:raise ValueError('invalid axis profile')
        off,anchor=max(spans,key=lambda t:(len(t[1]),len(set(t[1]))))
        if len(anchor)<2:raise ValueError('uninformative profile')
        groups[anchor].append((off,p,ny,nx,kind,bo,ax,spans,support))
    rows={};checks=0;scan_bytes=0
    for base,data in original:
        raw=np.frombuffer(data,np.uint8)
        for anchor,profiles in groups.items():
            if len(data)<len(anchor):continue
            scan_bytes+=len(data)
            if scan_bytes>max_scan_bytes:raise ValueError('profile scan byte budget exceeded')
            view=np.ndarray((len(data)-1,),dtype='<u2',buffer=data,strides=(1,))
            hits=np.flatnonzero(view==int.from_bytes(anchor[:2],'little'));hits=hits[hits<=len(data)-len(anchor)]
            for j,b in enumerate(anchor[2:],2):hits=hits[raw[hits+j]==b]
            for off,p,ny,nx,kind,bo,ax,spans,support in profiles:
                n=ny*nx*WIDTH[kind];starts=hits-off;starts=starts[(starts>=0)&(starts+p+n<=len(data))];checks+=len(starts)
                if checks>max_checks:raise ValueError('profile check budget exceeded')
                for o,b in spans:
                    for j,v in enumerate(b,o):starts=starts[raw[starts+j]==v]
                if not len(starts):continue
                for o,count,t,b,d in ax:
                    dt=np.dtype(('>' if b=='big' else '<')+{'uint8':'u1','int8':'i1','uint16':'u2','int16':'i2','uint32':'u4','int32':'i4','float32':'f4'}[t]);w=dt.itemsize
                    v=np.ndarray((len(data)-w+1,),dtype=dt,buffer=data,strides=(1,));keep=[]
                    for start in range(0,len(starts),8192):
                        s=starts[start:start+8192];a=v[s[:,None]+o+np.arange(count)*w].astype(np.float64);diff=np.diff(a,axis=1);ok=np.isfinite(a).all(1)
                        ok&=(diff==0).all(1) if d==0 else ((diff>=0).all(1)&(diff>0).any(1)) if d==1 else ((diff<=0).all(1)&(diff<0).any(1));keep.append(s[ok])
                    starts=np.concatenate(keep) if keep else np.empty(0,np.int64)
                for s in starts:
                    at=int(s)+p
                    if _numeric(data[at:at+n],kind,bo) is None:continue
                    k=(base+at,ny,nx,kind,bo)
                    if k not in rows:
                        if len(rows)>=max_candidates:raise ValueError('profile candidate limit exceeded')
                        rows[k]={'address':k[0],'shape':[ny,nx],'datatype':kind,'byte_order':bo,'profile_support':0,'profile_count':0,'verified_function':False}
                    rows[k]['profile_support']+=support;rows[k]['profile_count']+=1
    return {'schema_version':1,'backend':'family_edge_discovery','address_kind':'mapped_addresses','image_sha256':mapped_digest(original),'candidates':list(rows.values()),'diagnostics':{'profiles':len(model['profiles']),'checks':checks,'scan_bytes_budgeted':scan_bytes,'truncated':False},'verified_function':False}
