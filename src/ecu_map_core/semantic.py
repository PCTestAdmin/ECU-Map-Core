"""Reference fingerprints and experimental semantic grouping; no embedded data."""
import hashlib
import json
import math
import re
import numpy as np
from .learning import features

TOPICS = {
    "boost_pressure": r"ladedruck|boost pressure",
    "rail_pressure": r"raildruck|rail pressure",
    "driver_demand": r"fahrerwunsch|driver demand|driver wish",
    "torque_limit": r"drehmomentbegrenz|momentenbegrenz|torque limit",
    "injection_duration": r"einspritzdauer|injection duration",
    "injection_timing": r"einspritzbeginn|start of injection",
    "ignition_angle": r"zündwinkel|zuendwinkel|ignition angle|spark timing",
    "lambda": r"lambda",
    "coolant": r"kühlmittel|kuehlmittel|coolant",
}


def suggest_topic(description):
    """Weak description-only label, not a verified technical function."""
    labels = [k for k,p in TOPICS.items() if re.search(p, description, re.I)]
    return labels[0] if len(labels)==1 else None


def reference_descriptions(a2l_text):
    """Use existing bounded block parser; names/descriptions stay in memory."""
    from .reference import blocks, tokens
    out = {}
    for kind,t in blocks(tokens(a2l_text)):
        if kind=='CHARACTERISTIC' and len(t)>2 and t[2] in ('MAP','CURVE'):
            if t[0] in out:
                raise ValueError('ambiguous duplicate characteristic')
            out[t[0]] = t[1][1:-1]
    return out


def fingerprint(example):
    """Exact typed axes + payload + storage order, no name/address in key."""
    axes = example['axes']
    values = example['values']
    if len(axes) not in (1,2) or any(len(a)<2 for a in axes) or math.prod(map(len,axes))!=len(values):
        raise ValueError('invalid axes or payload shape')
    payload = [example['datatype'], example['storage_order'],
               [[float(v) for v in a] for a in axes], [float(v) for v in values]]
    return hashlib.sha256(json.dumps(payload, allow_nan=False, separators=(',',':')).encode()).hexdigest()


class ReferenceIndex:
    """Local exact-match index; a match suggests names, never proves function."""
    def __init__(self):
        self._names = {}

    def add(self, example, name):
        if not isinstance(name,str) or not name.strip():
            raise ValueError('nonempty reference name required')
        self._names.setdefault(fingerprint(example),set()).add(name)

    def identify(self, example):
        names = sorted(self._names.get(fingerprint(example), ()))
        return {'status': 'reference_match' if len(names)==1 else ('ambiguous' if names else 'unknown'),
                'name': names[0] if len(names)==1 else None,
                'alternatives': names, 'verified_function': False}


def index_reference_pair(a2l_text, firmware_lines, index=None):
    """Populate an in-memory index from identity-checked reference examples."""
    from .reference import ingest_references
    index = ReferenceIndex() if index is None else index
    examples, skipped = ingest_references(a2l_text, firmware_lines)
    for example in examples:
        try:
            index.add(example, example['name'])
        except ValueError:
            continue
    return index, skipped


def semantic_features(example):
    """Numeric inputs only: no symbols, descriptions, addresses or ECU IDs."""
    fingerprint(example)
    base = features(example['values'], example['datatype'])
    a = example['axes']
    extra = [float(len(a))]
    for i in range(2):
        if i>=len(a):
            extra.extend([0.]*5)
            continue
        v=np.asarray(a[i],dtype=np.float64)
        if not np.isfinite(v).all():
            raise ValueError('invalid axis')
        lo,hi=float(v.min()),float(v.max())
        extra.extend([np.log1p(len(v)), np.sign(lo)*np.log1p(abs(lo)),
                      np.sign(hi)*np.log1p(abs(hi)),np.log1p(hi-lo),
                      float(np.mean(np.diff(v)>0))])
    out=np.concatenate([base,extra])
    if not np.isfinite(out).all():
        raise ValueError('invalid features')
    return out


def prepare_reference_pair(a2l_text, firmware_lines):
    """Reference-backed examples after mandatory identity check.

    Topic labels are weak suggestions; a reviewer may replace or reject them.
    No files are written; return objects may contain confidential material.
    """
    from .reference import ingest_references
    descriptions=reference_descriptions(a2l_text)
    examples, skipped=ingest_references(a2l_text,firmware_lines)
    rows=[]
    for e in examples:
        d=descriptions.get(e['name'],'')
        try:
            key=fingerprint(e)
            f=semantic_features(e)
        except ValueError:
            continue
        rows.append((key,f,suggest_topic(d),e['name']))
    return rows,skipped


def unique_rows(rows):
    """Exclude conflicting labels and exact duplicates; ignore unlabelled rows."""
    data,conflicts={},set()
    for key,x,label,name in rows:
        if label is None:
            continue
        if label not in TOPICS and label!='other_reviewed':
            raise ValueError('unsupported topic')
        x=np.asarray(x,dtype=float)
        if x.shape!=(30,) or not np.isfinite(x).all():
            raise ValueError('invalid semantic feature vector')
        if key in data and data[key][1]!=label:
            conflicts.add(key)
        data[key]=(x,label)
    return {k:v for k,v in data.items() if k not in conflicts}


def fit_topics(rows, min_examples=5):
    """Train multiclass logistic baseline; reviewer must validate label quality."""
    from sklearn.preprocessing import StandardScaler
    from sklearn.linear_model import LogisticRegression
    from collections import Counter
    data=unique_rows(rows)
    counts=Counter(y for _,y in data.values())
    samples=[(x,y) for x,y in data.values() if counts[y]>=min_examples]
    if len({y for _,y in samples})<2:
        raise ValueError('insufficient supported classes')
    x,y=zip(*samples)
    x=np.stack(x)
    scaler=StandardScaler().fit(x)
    z=scaler.transform(x)
    clf=LogisticRegression(max_iter=1000,class_weight='balanced').fit(z,y)
    return {'schema_version':1,'classes':clf.classes_.tolist(),
            'mean':scaler.mean_.tolist(),'scale':scaler.scale_.tolist(),
            'coef':clf.coef_.tolist(),'intercept':clf.intercept_.tolist(),
            'min_z':z.min(axis=0).tolist(),'max_z':z.max(axis=0).tolist(),
            'training_count':len(y)}


def predict_features(x, model, *, min_score=.8, min_margin=.25):
    """Uncalibrated class scores with conservative rejection. Not a map name."""
    if model.get('schema_version')!=1 or not (0<=min_score<=1 and 0<=min_margin<=1):
        raise ValueError('invalid schema or thresholds')
    classes=model['classes']
    if len(classes)<2 or len(set(classes))!=len(classes) or any(c not in TOPICS and c!='other_reviewed' for c in classes):
        raise ValueError('invalid classes')
    x=np.asarray(x,dtype=float)
    mean,scale,lo,hi=[np.asarray(model[k],dtype=float) for k in ('mean','scale','min_z','max_z')]
    if any(v.shape!=(30,) or not np.isfinite(v).all() for v in (x,mean,scale,lo,hi)) or np.any(scale<=0) or np.any(lo>hi):
        raise ValueError('invalid normalization')
    z=(x-mean)/scale
    if not np.isfinite(z).all() or np.any(z<lo-1) or np.any(z>hi+1):
        return {'topic':None,'status':'out_of_training_range','score':None}
    w,b=np.asarray(model['coef'],dtype=float),np.asarray(model['intercept'],dtype=float)
    n=1 if len(classes)==2 else len(classes)
    if w.shape!=(n,30) or b.shape!=(n,) or not np.isfinite(w).all() or not np.isfinite(b).all():
        raise ValueError('invalid classifier coefficients')
    logits=w@z+b
    if not np.isfinite(logits).all():
        raise ValueError('nonfinite class logits')
    if n==1:
        p=1/(1+np.exp(-np.clip(logits[0],-700,700)))
        scores=np.array([1-p,p])
    else:
        p=np.exp(logits-logits.max())
        scores=p/p.sum()
    ranked=np.argsort(scores)[::-1]
    best,second=ranked[:2]
    score=float(scores[best])
    accepted=score>=min_score and score-float(scores[second])>=min_margin and classes[best]!='other_reviewed'
    return {'topic':classes[best] if accepted else None,
            'status':'topic_hypothesis' if accepted else 'unknown','score':score}


def predict_topic(example, model, **kwargs):
    return predict_features(semantic_features(example), model, **kwargs)


def evaluate_topics(train_rows,test_rows,**kwargs):
    """Group related firmware before splitting; exact duplicate exclusion.

    Report weak-label agreement, including rejected and unseen classes.
    Does not measure autonomous discovery or verified semantic correctness.
    """
    train_rows,test_rows=list(train_rows),list(test_rows)
    model=fit_topics(train_rows)
    seen={r[0] for r in train_rows}
    # Also exclude numerically identical feature vectors.
    seen_features={np.asarray(r[1],dtype=float).tobytes() for r in train_rows}
    test=unique_rows(test_rows)
    test={k:v for k,v in test.items() if k not in seen and v[0].tobytes() not in seen_features}
    accepted=correct=unseen=0
    for x,y in test.values():
        if y not in model['classes']:
            unseen+=1
        p=predict_features(x,model,**kwargs)['topic']
        accepted+=int(p is not None)
        correct+=int(p==y)
    return {'test_count':len(test),'accepted':accepted,'correct':correct,
            'unseen_class':unseen,'coverage':accepted/len(test) if test else None,
            'agreement_when_accepted':correct/accepted if accepted else None,
            'status':'weak_label_evaluation_only'},model
