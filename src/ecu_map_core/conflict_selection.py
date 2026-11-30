"""Optional non-overlapping view of packed typed map hypotheses."""
from bisect import bisect_right
import math
WIDTH={'uint8':1,'int8':1,'uint16':2,'int16':2,'uint32':4,'int32':4,'float32':4}


def select_intervals(rows, *, threshold=.5, mode='nonoverlap', max_candidates=200000):
    """Choose and retain competing keys; optional display policy, not proof.

    Weighted interval scheduling maximizes the sum of score margins above
    threshold. Genuine overlapping maps and aliases may be relegated to
    alternatives; no hypotheses are deleted.
    """
    if not math.isfinite(threshold) or not 0<=threshold<=1 or mode not in ('same_start','nonoverlap') or type(max_candidates) is not int or not 1<=max_candidates<=1000000:
        raise ValueError('invalid selection options')
    items=[];below=[];seen=set()
    for i,(k,s) in enumerate(rows):
        if i>=max_candidates:raise ValueError('candidate limit exceeded')
        at,ny,nx,kind,bo=k
        if any(type(q) is not int for q in (at,ny,nx)) or not 0<=at<2**64 or not 1<=ny<=1024 or not 1<=nx<=1024 or kind not in WIDTH or bo not in ('little','big','not_applicable') or (WIDTH[kind]==1)!=(bo=='not_applicable') or not math.isfinite(s) or not 0<=s<=1 or k in seen:
            raise ValueError('invalid or duplicate candidate')
        end=at+ny*nx*WIDTH[kind]
        if end>2**64:raise ValueError('invalid range')
        seen.add(k)
        if s<threshold:below.append((k,s));continue
        items.append((k,s,end))
    if mode=='same_start':
        ordered=sorted(items,key=lambda q:(q[0][0],-q[1],q[0]))
        chosen=set();previous=None
        for k,s,end in ordered:
            if k[0]!=previous:chosen.add(k);previous=k[0]
    else:
        ordered=sorted(items,key=lambda q:(q[2],q[0],-q[1]))
        ends=[q[2] for q in ordered];prev=[];dp=[0.];take=[]
        for i,(k,s,end) in enumerate(ordered):
            j=bisect_right(ends,k[0],0,i);prev.append(j)
            w=max(s-threshold,1e-12);value=dp[j]+w
            use=value>dp[-1];take.append(use);dp.append(value if use else dp[-1])
        chosen=set();i=len(ordered)
        while i:
            if take[i-1]:chosen.add(ordered[i-1][0]);i=prev[i-1]
            else:i-=1
    return {'selected':[(k,s) for k,s,e in items if k in chosen],
            'competing':[(k,s) for k,s,e in items if k not in chosen],
            'below_threshold':below,'threshold':threshold,'mode':mode,'verified_function':False}
