"""Recover single packed records in gaps between unverified record spans."""
from collections import defaultdict
from itertools import product
import math
import struct

_FORMAT={'uint8':'B','int8':'b','uint16':'H','int16':'h','uint32':'I','int32':'i','float32':'f'}
_WIDTH={k:struct.calcsize(v) for k,v in _FORMAT.items()}


def recovery_profiles():
    axes=tuple(_FORMAT)
    for count,x,z in product(('uint8','uint16'),axes,axes):
        for pad in (0,1) if count=='uint8' else (0,):
            yield (1,count,x,None,z,pad)
    for count,x,y,z in product(('uint8','uint16'),axes,axes,axes):
        yield (2,count,x,y,z,0)


def _padding(data,start,end):
    return start==end or all(b==0 for b in data[start:end]) or all(b==255 for b in data[start:end])


def recover_record_gaps(data,seeds,*,max_gap=4096,max_padding=2,allow_flat_axes=False,
                        max_checks=2_000_000,max_candidates=100000):
    """Test a packed record fitting both gap boundaries; retain all layouts.

    Seeds are (record start, record end) in the original segment. Neither
    seeds nor recovered records are verified. No recursive propagation.
    """
    if not isinstance(data,bytes) or len(data)>128*1024*1024:
        raise ValueError('invalid data')
    if any(type(n) is not int for n in (max_gap,max_padding,max_checks,max_candidates)) or not (4<=max_gap<=65536 and 0<=max_padding<=8 and 1<=max_checks<=10_000_000 and 1<=max_candidates<=100000):
        raise ValueError('invalid limits')
    if type(allow_flat_axes) is not bool:raise ValueError('invalid flat axis flag')
    spans=[]
    for i,seed in enumerate(seeds):
        if i>=100000:raise ValueError('seed limit')
        a,b=seed
        if type(a) is not int or type(b) is not int or not 0<=a<b<=len(data):raise ValueError('invalid seed interval')
        spans.append((a,b))
    merged=[]
    for a,b in sorted(set(spans)):
        if merged and a<=merged[-1][1]:merged[-1]=(merged[-1][0],max(b,merged[-1][1]))
        else:merged.append((a,b))
    profiles=defaultdict(list)
    for dim,ct,xt,yt,zt,pad in recovery_profiles():
        profiles[dim,_WIDTH[ct],_WIDTH[xt],_WIDTH[yt] if yt else 0,_WIDTH[zt],pad].append((xt,yt,zt))
    rows={};checks=0;gaps=0;stop=None
    def read(at,n,kind,order):return struct.unpack_from(('>' if order=='big' else '<')+str(n)+_FORMAT[kind],data,at)
    def valid_axis(vals):
        return all(math.isfinite(v) for v in vals) and (allow_flat_axes or min(vals)!=max(vals)) and (all(a<=b for a,b in zip(vals,vals[1:])) or all(a>=b for a,b in zip(vals,vals[1:])))
    for (_,left),(right,_) in zip(merged,merged[1:]):
        if not 4<=right-left<=max_gap:continue
        gaps+=1
        for lead in range(max_padding+1):
            h=left+lead
            if h>=right or not _padding(data,left,h):continue
            for tail in range(max_padding+1):
                end=right-tail
                if end<=h or not _padding(data,end,right):continue
                for (dim,cw,xw,yw,zw,pad),types in profiles.items():
                    if h+dim*cw+pad>=end:continue
                    orders=('little',) if max(cw,xw,yw,zw)==1 else ('little','big')
                    for bo in orders:
                        if checks>=max_checks:stop='check_limit';break
                        checks+=1
                        nx=int.from_bytes(data[h:h+cw],bo);ny=int.from_bytes(data[h+cw:h+2*cw],bo) if dim==2 else 1
                        if not 2<=nx<=64 or (dim==2 and not 2<=ny<=64):continue
                        xo=h+dim*cw+pad;yo=xo+nx*xw;zo=yo+ny*yw
                        if zo+nx*ny*zw!=end or not _padding(data,h+dim*cw,xo):continue
                        for xt,yt,zt in types:
                            x=read(xo,nx,xt,bo)
                            if not valid_axis(x):continue
                            y=read(yo,ny,yt,bo) if yt else ()
                            if y and not valid_axis(y):continue
                            z=read(zo,nx*ny,zt,bo)
                            if not all(math.isfinite(v) for v in z):continue
                            k=(zo,ny,nx,zt,'not_applicable' if zw==1 else bo)
                            if k not in rows and len(rows)>=max_candidates:stop='candidate_limit';break
                            obs={'record_start':h,'record_end':end,'x_offset':xo,'y_offset':yo if yt else None,'x_type':xt,'y_type':yt,'header_count_width':cw,'axis_byte_order':bo,'leading_padding':lead,'trailing_padding':tail,'flat_axis':min(x)==max(x) or bool(y and min(y)==max(y))}
                            row=rows.setdefault(k,{'data_offset':zo,'shape':[ny,nx],'datatype':zt,'byte_order':k[-1],'end_offset':end,'gap':[left,right],'observations':[],'verified_function':False,'verified_axes':False})
                            if obs not in row['observations']:row['observations'].append(obs)
                        if stop:break
                    if stop:break
                if stop:break
            if stop:break
        if stop:break
    return {'candidates':list(rows.values()),'diagnostics':{'gaps_examined':gaps,'checks':checks,'truncated':stop is not None,'stop_reason':stop,'seed_spans':len(merged)},'status':'bracketed_record_hypotheses','verified_function':False}
