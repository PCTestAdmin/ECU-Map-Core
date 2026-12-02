"""Conservative competition between overlapping typed map hypotheses."""

def conflict_options(floor,margin,overlap,max_checks):
    import math
    if any(type(x) not in (int,float) or not math.isfinite(x) for x in (floor,margin,overlap)) or not 0<=floor<=1 or not 0<=margin<=1 or not 0<overlap<=1:
        raise ValueError("invalid competition thresholds")
    if type(max_checks) is not int or not 1<=max_checks<=10000000:
        raise ValueError("invalid competition work budget")
    return dict(minimum_score=float(floor),min_score_margin=float(margin),
                competing_overlap=float(overlap),max_conflict_checks=max_checks)


def competing_layouts(rows,population,eligible,options):
    """Return vetoed indices, comparison count, and budget exhaustion.

    Compare overlap relative to the shorter payload. Both members of a
    near tie abstain; a clear winner vetoes its lower-scoring competitor.
    No transitive clustering, no cross-segment comparisons, no name
    assumptions. A budget failure disables the entire novel population.
    """
    from collections import defaultdict
    floor=options["minimum_score"];margin=options["min_score_margin"]
    overlap=options["competing_overlap"];limit=options["max_conflict_checks"]
    groups=defaultdict(list);veto=set();checks=0
    for i in eligible:
        if rows[i]["rank_score"]>=max(0.,floor-margin):
            k,seg,_,end,_=population[i]
            groups[seg].append((k[0],end,i))
    for group in groups.values():
        active=[]
        for start,end,i in sorted(group):
            active=[(a,b,j) for a,b,j in active if b>start]
            for a,b,j in active:
                checks+=1
                if checks>limit:
                    return set(eligible),checks,True
                intersection=min(end,b)-start
                if intersection<overlap*min(end-start,b-a):continue
                si,sj=rows[i]["rank_score"],rows[j]["rank_score"]
                if sj>=si-margin:veto.add(i)
                if si>=sj-margin:veto.add(j)
            active.append((start,end,i))
    return veto,checks,False
