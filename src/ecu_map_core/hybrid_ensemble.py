"""Three-view hybrid ensemble with explicit disagreement (not calibrated confidence)."""
import numpy as np
from .axis_ranker import _fit_view
from .axis_context import axis_context_features
from .recurrence_context import recurrence_features,native_graph_features
from .ranking import _matrix,score_features,_validate

VIEW_SPECS=((5,60),(6,76),(7,88))
WEIGHTS=(0.6,0.2,0.2)
FEATURE_COUNT=88


def ensemble_features(data,keys,base):
    """Expand aligned 48 hybrid features to 88, using original segments."""
    base=_matrix(base,48)
    if len(keys)!=len(base):raise ValueError('unaligned hybrid features')
    return np.column_stack((base,axis_context_features(data,keys),
                            recurrence_features(data,keys),
                            native_graph_features(keys,base[:,47]))).astype(np.float32)


def fit_hybrid_ensemble(x,y,*,initial_nonmatches=100000,stratum_limit=80000):
    """Fit three local numeric models on the same reviewed training groups.

    Model weights are fixed exploratory defaults, not probabilities. Review
    new-lineage performance before promotion. Never publish private models.
    """
    x=_matrix(x,FEATURE_COUNT);members=[]
    for schema,count in VIEW_SPECS:
        members.append(_fit_view(x[:,:count],y,feature_count=count,schema=schema,
                      initial_nonmatches=initial_nonmatches,stratum_limit=stratum_limit))
    return {'schema_version':8,'backend':'hybrid_multi_view','feature_count':FEATURE_COUNT,
            'weights':list(WEIGHTS),'members':members}


def validate_ensemble(model):
    if (not isinstance(model,dict) or model.get('schema_version')!=8 or
        model.get('backend')!='hybrid_multi_view' or model.get('feature_count')!=FEATURE_COUNT or
        model.get('weights')!=list(WEIGHTS) or not isinstance(model.get('members'),list) or
        len(model['members'])!=len(VIEW_SPECS)):
        raise ValueError('invalid ensemble schema or weights')
    for member,(schema,count) in zip(model['members'],VIEW_SPECS):
        if not isinstance(member,dict) or (member.get('schema_version'),member.get('feature_count'))!=(schema,count):
            raise ValueError('invalid member feature schema')
        _validate(member)


def score_hybrid_ensemble(x,model):
    """Return weighted score, individual scores and their range.

    A large range can highlight review candidates. Small disagreement
    does not establish a correct map. All scores are uncalibrated.
    """
    validate_ensemble(model);x=_matrix(x,FEATURE_COUNT)
    views=np.column_stack([score_features(x[:,:count],member)
                 for member,(_,count) in zip(model['members'],VIEW_SPECS)])
    score=0.6*views[:,0]+0.2*views[:,1]+0.2*views[:,2]
    return score,views,np.ptp(views,axis=1)
