"""Local axis-aware hybrid training with hard-reference-nonmatch sampling."""
import numpy as np
from .ranking import unique_training_rows,score_features

FEATURE_COUNT=60


def fit_axis_ranker(x,y,*,initial_nonmatches=100000,stratum_limit=80000):
    """Fit only on local training groups; nonmatches are not proven nonmaps.

    A first training-only model divides nonmatches into hard/easy strata.
    Train the final 180-tree model with inverse sampling weights per stratum.
    The portable output contains private learned parameters; never commit it.
    """
    return _fit_view(x,y,feature_count=FEATURE_COUNT,schema=5,
                     initial_nonmatches=initial_nonmatches,stratum_limit=stratum_limit)


def _fit_view(x,y,*,feature_count,schema,initial_nonmatches=100000,stratum_limit=80000):
    """Train one of the three bounded hybrid views with identical sampling."""
    if (schema,feature_count) not in ((5,60),(6,76),(7,88),(9,70),(10,52)):
        raise ValueError('unsupported view')
    from sklearn.ensemble import HistGradientBoostingClassifier
    if any(type(v) is not int or not 10<=v<=200000 for v in (initial_nonmatches,stratum_limit)):
        raise ValueError('invalid sampling limits')
    x,y=unique_training_rows(x,y,feature_count=feature_count)
    pos=np.flatnonzero(y);neg=np.flatnonzero(~y)
    if min(len(pos),len(neg))<10:raise ValueError('insufficient distinct examples')
    rng=np.random.default_rng(0)
    def sample(rows,limit):return rows if len(rows)<=limit else rng.choice(rows,limit,replace=False)
    def model(n):return HistGradientBoostingClassifier(max_iter=n,max_leaf_nodes=63,min_samples_leaf=12,l2_regularization=1,random_state=0,early_stopping=False)
    keep=sample(neg,initial_nonmatches);idx=np.sort(np.r_[pos,keep]);w=np.where(y[idx],5.,len(neg)/len(keep))
    m=model(100);m.fit(x[idx],y[idx],sample_weight=w)
    scores=np.empty(len(neg),np.float64)
    for start in range(0,len(neg),32768):scores[start:start+32768]=m.predict_proba(x[neg[start:start+32768]])[:,1]
    hard=neg[scores>=.1];easy=neg[scores<.1]
    kh=sample(hard,stratum_limit);ke=sample(easy,stratum_limit)
    ids=np.r_[pos,kh,ke];weights=np.r_[np.full(len(pos),5.),np.full(len(kh),len(hard)/max(1,len(kh))),np.full(len(ke),len(easy)/max(1,len(ke)))];order=np.argsort(ids)
    final=model(180);final.fit(x[ids[order]],y[ids[order]],sample_weight=weights[order])
    trees=[]
    for stage in final._predictors:
        if len(stage)!=1 or any(stage[0].nodes['is_categorical']):raise ValueError('unsupported tree structure')
        trees.append([[int(n['feature_idx']),float(n['num_threshold']),int(n['left']),int(n['right']),float(n['value']),bool(n['is_leaf'])] for n in stage[0].nodes])
    portable={'schema_version':schema,'feature_count':feature_count,'base':float(final._baseline_prediction[0,0]),'trees':trees}
    check=x[::max(1,len(x)//3000)]
    if not np.allclose(score_features(check,portable),final.predict_proba(check)[:,1],atol=1e-10,rtol=0):raise ValueError('portable model parity check failed')
    return portable
