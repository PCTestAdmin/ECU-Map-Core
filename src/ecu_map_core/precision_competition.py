"""Conservative competition between overlapping typed map hypotheses."""

def conflict_options(floor,margin,overlap,max_checks):
    import math
    if any(type(x) not in (int,float) or not math.isfinite(x) for x in (floor,margin,overlap)) or not 0<=floor<=1 or not 0<=margin<=1 or not 0<overlap<=1:
        raise ValueError("invalid competition thresholds")
    if type(max_checks) is not int or not 1<=max_checks<=10000000:
        raise ValueError("invalid competition work budget")
    return dict(minimum_score=float(floor),min_score_margin=float(margin),
                competing_overlap=float(overlap),max_conflict_checks=max_checks)


def strongest_rivals(rows,population,eligible,options):
    """Strongest score among substantially overlapping typed alternatives.

    Compare overlap relative to the shorter payload. No transitive clustering,
    cross-segment comparisons or name assumptions. Partial results from a
    work-budget failure must not be used.
    """
    from collections import defaultdict
    floor=options["minimum_score"];margin=options["min_score_margin"]
    overlap=options["competing_overlap"];limit=options["max_conflict_checks"]
    groups=defaultdict(list);rivals={};checks=0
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
                    return {},checks,True
                intersection=min(end,b)-start
                if intersection<overlap*min(end-start,b-a):continue
                si,sj=rows[i]["rank_score"],rows[j]["rank_score"]
                rivals[i]=max(rivals.get(i,-1.),sj)
                rivals[j]=max(rivals.get(j,-1.),si)
            active.append((start,end,i))
    return rivals,checks,False


def competing_layouts(rows,population,eligible,options):
    """Both near ties abstain; a clear winner vetoes its competitor."""
    rivals,checks,exhausted=strongest_rivals(rows,population,eligible,options)
    if exhausted:return set(eligible),checks,True
    margin=options["min_score_margin"]
    return {i for i,s in rivals.items() if s>=rows[i]["rank_score"]-margin},checks,False
