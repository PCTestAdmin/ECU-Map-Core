"""Local exact alignment between ordered, unique binary landmarks."""
from bisect import bisect_left,bisect_right
from collections import defaultdict
from .linked_transfer import _anchor_locations
from .context_transfer import _segments,mapped_digest,_WIDTH as WIDTH


class LandmarkMatcher:
    """Search within ordered pairs of globally unique 32-byte landmarks."""
    def __init__(self,source,target,*,max_gap=65536,neighbor_count=3,
                 require_context=True,max_work=20000000,max_search_bytes=2**36):
        self.source=_segments(source);self.target=_segments(target)
        self.sb=[p for p,b in self.source];self.tb=[p for p,b in self.target]
        if (type(max_gap) is not int or not 1024<=max_gap<=131072 or
                type(neighbor_count) is not int or not 1<=neighbor_count<=4 or
                type(require_context) is not bool or type(max_work) is not int or
                not 1<=max_work<=20000000 or type(max_search_bytes) is not int or
                not 1<=max_search_bytes<=2**40):
            raise ValueError('invalid alignment options')
        self.max_gap=max_gap;self.k=neighbor_count;self.context=require_context;self.cache={}
        if sum(max(0,(len(b)-32)//32+1) for _,b in self.source)>250000:
            raise ValueError('anchor budget exceeded')
        tokens={b[p:p+32] for _,b in self.source for p in range(0,len(b)-31,32)
                if len(set(b[p:p+32]))>=8}
        a,wa=_anchor_locations(self.source,tokens,max_work)
        b,wb=_anchor_locations(self.target,tokens,max_work-wa)
        self.groups=defaultdict(list)
        for t,p in a.items():
            if t not in b:continue
            j=bisect_right(self.sb,p)-1;k=bisect_right(self.tb,b[t])-1
            self.groups[j,k].append((p,b[t]))
        for key in self.groups:self.groups[key].sort()
        self.positions={key:[x[0] for x in v] for key,v in self.groups.items()}
        self.anchor_count=sum(map(len,self.groups.values()))
        self.work=wa+wb;self.max_work=max_work
        self.search_bytes=0;self.max_search_bytes=max_search_bytes

    def _charge(self,n):
        self.work+=1;self.search_bytes+=n
        if self.work>self.max_work or self.search_bytes>self.max_search_bytes:
            raise ValueError('alignment work limit exceeded')

    def locate(self,at,n):
        if type(at) is not int or type(n) is not int or not 0<=at<2**64 or not 1<=n<=278528:
            raise ValueError('invalid record span')
        if (at,n) in self.cache:return self.cache[at,n]
        j=bisect_right(self.sb,at)-1;out=set()
        if j<0 or at+n>self.sb[j]+len(self.source[j][1]):return out
        base,raw=self.source[j];p=at-base;needle=raw[p:p+n]
        for (sj,tj),pairs in self.groups.items():
            if sj!=j:continue
            ps=self.positions[sj,tj];l=bisect_right(ps,at-32)
            r=bisect_left(ps,at+n);tb,dst=self.target[tj]
            for left,tl in pairs[max(0,l-self.k):l]:
                if at-left-32>self.max_gap:continue
                for right,tr in pairs[r:r+self.k]:
                    if right-at-n>self.max_gap or tl+32>tr or tr-tl>2*self.max_gap+n+64:continue
                    span=(right-left+32)+(tr-tl+32)
                    self._charge(span)
                    # Compare the entire bracket, not merely the payload at a shift.
                    if right-left==tr-tl and raw[left-base:right-base+32]==dst[tl-tb:tr-tb+32]:
                        out.add(tl+at-left);continue
                    # Different anchor displacements are allowed only when the
                    # local record (or its expanded context) is unique on both sides.
                    for c in (0,4,8,16,32,64,128):
                        if self.context and c==0 and len(set(needle))<8:continue
                        a=at-c;end=at+n+c
                        if a<left+32 or end>right:continue
                        pat=raw[a-base:end-base]
                        if self.context and len(set(pat))<6:continue
                        self._charge(2*span)
                        s=raw.find(pat,left+32-base,right-base)
                        if s!=a-base or raw.find(pat,s+1,right-base)>=0:continue
                        v=dst.find(pat,tl+32-tb,tr-tb)
                        if v<0 or dst.find(pat,v+1,tr-tb)>=0:continue
                        out.add(tb+v+c);break
        self.cache[at,n]=out
        return out


def _records(definitions):
    for i,r in enumerate(definitions['candidates']):
        if i>=10000:raise ValueError('record limit exceeded')
        at=r.get('address');start=r.get('record_start');shape=r.get('shape')
        kind=r.get('datatype');bo=r.get('byte_order');axes=r.get('axes');name=r.get('name')
        if (r.get('reviewed') is not True or r.get('packed') is not True or
                not isinstance(name,str) or not name.strip() or len(name)>1024 or
                type(at) is not int or type(start) is not int or not 0<=start<=at or at-start>16384 or
                not isinstance(shape,(list,tuple)) or len(shape)!=2 or
                any(type(n) is not int or not 1<=n<=1024 for n in shape) or shape[0]*shape[1]>65536 or
                kind not in WIDTH or bo not in ('little','big','not_applicable') or
                (WIDTH[kind]==1)!=(bo=='not_applicable') or not isinstance(axes,(list,tuple)) or
                len(axes) not in (1,2) or (len(axes)==1 and shape[0]!=1)):
            continue
        valid=True
        for k,a in enumerate(axes):
            aa=a.get('address');count=a.get('count');typ=a.get('datatype');order=a.get('byte_order')
            if (type(aa) is not int or aa<0 or type(count) is not int or
                    count!=(shape[1] if k==0 else shape[0]) or typ not in WIDTH or
                    order not in ('little','big','not_applicable') or (WIDTH[typ]==1)!=(order=='not_applicable')):
                valid=False;break
            if start<at and not start<=aa<=at-count*WIDTH[typ]:
                valid=False;break
        if valid:yield r


def _key(r):return r['address'],tuple(r['shape']),r['datatype'],r['byte_order']


def _merge(rows, *, mode='union'):
    grouped=defaultdict(list)
    for r in rows:grouped[_key(r)].append(r)
    out=[]
    for (at,shape,kind,bo),rr in sorted(grouped.items()):
        methods=sorted({m for r in rr for m in r['methods']})
        if mode=='agreement' and len(methods)<2:continue
        names=sorted({n for r in rr for n in r['name_alternatives']})
        counts={len(r['axes']) for r in rr}
        axes=[];conflict=len(counts)>1 or any(r.get('axis_conflict',False) for r in rr)
        if len(counts)==1:
            for i in range(next(iter(counts))):
                opts={(a['address'],a['count'],a['datatype'],a['byte_order'])
                      for r in rr if (a:=r['axes'][i])['address'] is not None}
                if len(opts)==1:
                    a,n,t,b=next(iter(opts));axes.append({'address':a,'count':n,'datatype':t,'byte_order':b})
                else:
                    meta={(r['axes'][i]['count'],r['axes'][i]['datatype'],r['axes'][i]['byte_order']) for r in rr if r['axes'][i]['count'] is not None}
                    n,t,b=next(iter(meta)) if len(meta)==1 else (None,None,None)
                    axes.append({'address':None,'count':n,'datatype':t,'byte_order':b})
                    if len(meta)>1:conflict=True
                    if len(opts)>1:conflict=True
        name=names[0] if len(names)==1 and not conflict and any(r.get('name')==names[0] for r in rr) else None
        out.append({'address':at,'shape':list(shape),'datatype':kind,'byte_order':bo,
                    'name':name,'name_alternatives':names,'axes':axes,
                    'all_axes_located':bool(axes) and not conflict and all(a['address'] is not None for a in axes),
                    'axis_conflict':conflict,'methods':methods,
                    'source_observations':rr,'reference_assisted':True,
                    'verified_function':False,'verified_axes':False})
    return out


def align_linked_records(source,target,definitions,*,same_lineage=False,max_gap=65536,
                         neighbor_count=3,require_context=True,max_work=20000000,
                         max_search_bytes=2**36):
    """Match unchanged records within unique ordered brackets, independently locate axes.

    Without caller-attested lineage, names remain alternatives. No target
    definitions are needed. Neither a name nor axis linkage is verified.
    """
    src=_segments(source);dst=_segments(target)
    if definitions.get('address_kind')!='mapped_addresses' or definitions.get('image_sha256')!=mapped_digest(src):
        raise ValueError('source image mismatch')
    if type(same_lineage) is not bool:raise ValueError('invalid lineage attestation')
    digest=mapped_digest(dst)
    if mapped_digest(src)==digest:raise ValueError('identical images')
    result={'schema_version':1,'backend':'landmark_reference_alignment','address_kind':'mapped_addresses',
            'image_sha256':digest,'candidates':[],'verified_function':False,
            'rejected':{},'truncated':False}
    m=LandmarkMatcher(src,dst,max_gap=max_gap,neighbor_count=neighbor_count,
                      require_context=require_context,max_work=max_work,max_search_bytes=max_search_bytes)
    def reject(s):result['rejected'][s]=result['rejected'].get(s,0)+1
    for r in _records(definitions):
        at=r['address'];start=r['record_start'];shape=r['shape'];kind=r['datatype'];bo=r['byte_order']
        size=shape[0]*shape[1]*WIDTH[kind];loc=m.locate(start,at-start+size)
        if len(loc)!=1:reject('ambiguous_record');continue
        pos=next(iter(loc))+at-start;ax=[]
        for a in r['axes']:
            aa=a['address'];n=a['count']*WIDTH[a['datatype']]
            if start<at:ap=pos+aa-at
            else:
                ps=m.locate(aa,n);ap=next(iter(ps)) if len(ps)==1 else None
            ax.append(dict(a,address=ap,source_address=aa))
        result['candidates'].append({'address':pos,'shape':list(shape),'datatype':kind,'byte_order':bo,
             'name':r['name'] if same_lineage else None,'name_alternatives':[r['name']],
             'source_address':at,'axes':ax,'all_axes_located':all(a['address'] is not None for a in ax),
             'methods':['landmarks'],'evidence_grade':r.get('evidence_grade'),
             'payload_changed':False,'verified_function':False,'verified_axes':False})
    result.update(anchor_count=m.anchor_count,alignment_checks=m.work,search_bytes_budgeted=m.search_bytes)
    result['candidates']=_merge(result['candidates'])
    return result
