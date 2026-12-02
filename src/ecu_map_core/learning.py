"""Local, experimental payload-window learning; not autonomous map discovery."""
import struct
from hashlib import sha256
import numpy as np

TYPES = {'UBYTE':'B','SBYTE':'b','UWORD':'H','SWORD':'h','ULONG':'I','SLONG':'i','FLOAT32_IEEE':'f'}


def features(values, kind):
    """Nineteen numerical features independent of address or symbol names."""
    v = np.asarray(values, dtype=np.float64)
    if kind not in TYPES or v.ndim != 1 or not 4 <= len(v) <= 4096 or not np.isfinite(v).all():
        raise ValueError('unsupported window')
    lo, hi = float(v.min()), float(v.max())
    if not np.isfinite(hi-lo):
        raise ValueError('unsupported value range')
    z = (v-lo)/max(hi-lo, 1e-30)
    d = np.diff(z)
    return np.array([np.log1p(len(v)), np.sign(lo)*np.log1p(abs(lo)),
        np.sign(hi)*np.log1p(abs(hi)), z.mean(), z.std(), np.abs(d).mean(),
        np.abs(d).max(), (d==0).mean(), (d>=0).mean(), (d<=0).mean(),
        len(np.unique(v))/len(v), (v==0).mean(), *[float(kind==k) for k in TYPES]])


def build_windows(image, refs, axes, layouts, order, seed=0):
    """Direct external-axis payloads only; negatives are reference nonmatches.

    The same reference-derived size/type is supplied to positive and negative
    windows. Shifted windows are hard negatives for exact starts, not proof
    of non-calibration content. The caller must verify firmware identity first.
    """
    from .reference import extract_external
    rng = np.random.default_rng(seed)
    starts = {r.address for r in refs} | {v[0] for v in axes.values()}
    rows = []
    for ref in refs:
        if not all(a[0]=='COM_AXIS' for a in ref.axes):
            continue
        try:
            e = extract_external(image, ref, axes, layouts, order)
            n, kind = len(e['values']), e['datatype']
            if not 4 <= n <= 4096:
                continue
            fmt = ('<' if order=='MSB_LAST' else '>') + str(n) + TYPES[kind]
            size = struct.calcsize(fmt)
            w = size//n
            for label, addr in [(1,ref.address), (0,ref.address+w),
                (0,ref.address-w), (0,ref.address+w*int(rng.integers(2,max(3,n+1))))]:
                if not label and addr in starts:
                    continue
                try:
                    raw = image.read(addr,size)
                    f = features(struct.unpack(fmt,raw),kind)
                except (ValueError,struct.error):
                    continue
                key = sha256((kind+':'+order+':').encode()+raw).digest()
                rows.append((key,f,label))
        except (ValueError,KeyError,IndexError,struct.error):
            continue
    return rows


def read_training_pair(a2l_text, hex_lines, seed=0):
    """Read a matched pair locally and return private examples in memory."""
    from .reference import load_a2l, parse_firmware, verify_identity
    refs, axes, layouts, order, epk, addr = load_a2l(a2l_text)
    image = parse_firmware(hex_lines)
    verify_identity(image, epk, addr)
    return build_windows(image, refs, axes, layouts, order, seed)


def unique_rows(rows):
    """Discard exact duplicates and contradictory labels."""
    unique, conflicts = {}, set()
    for key, f, y in rows:
        if y not in (0,1):
            raise ValueError('binary labels required')
        if key in unique and unique[key][1] != y:
            conflicts.add(key)
        unique[key] = (f,y)
    return {k:v for k,v in unique.items() if k not in conflicts}


def _arrays(rows):
    if not rows:
        raise ValueError('no unique windows')
    x,y = zip(*rows.values())
    return np.stack(x), np.asarray(y)


def _fit(rows, seed):
    from sklearn.preprocessing import StandardScaler
    from sklearn.neural_network import MLPClassifier
    x,y = _arrays(rows)
    if len(set(y)) != 2:
        raise ValueError('both training classes required')
    scaler = StandardScaler().fit(x)
    model = MLPClassifier(hidden_layer_sizes=(32,16), max_iter=180,
                          random_state=seed, early_stopping=False)
    model.fit(scaler.transform(x),y)
    weights = {'schema_version':1, 'mean':scaler.mean_.tolist(),
        'scale':scaler.scale_.tolist(), 'weights':[w.tolist() for w in model.coefs_],
        'bias':[b.tolist() for b in model.intercepts_]}
    return scaler, model, weights


def fit_model(rows, seed=0):
    """Fit an experimental model; no validation implied."""
    return _fit(unique_rows(rows),seed)[2]


def evaluate_split(train_rows, test_rows, seed=0):
    """Caller must group related firmware together before passing splits.

    Exact duplicate exclusion is not a near-duplicate or lineage guarantee.
    Fixed threshold 0.5 is uncalibrated. Single-class tests are not valid
    discrimination benchmarks; return null for undefined metrics.
    """
    from sklearn.metrics import confusion_matrix, average_precision_score, roc_auc_score
    train_rows, test_rows = list(train_rows), list(test_rows)
    train, test = unique_rows(train_rows), unique_rows(test_rows)
    seen = {r[0] for r in train_rows}
    test = {k:v for k,v in test.items() if k not in seen}
    scaler, model, weights = _fit(train,seed)
    result = {'train':len(train), 'test':len(test),
              'test_positive':sum(y for _,y in test.values()),
              'converged_before_limit':bool(model.n_iter_ < model.max_iter),
              'status':'insufficient_test_classes'}
    if not test:
        return result,weights
    tx,ty = _arrays(test)
    p = model.predict_proba(scaler.transform(tx))[:,1]
    tn,fp,fn,tp = confusion_matrix(ty,p>=.5,labels=[0,1]).ravel()
    valid = len(set(ty)) == 2
    result.update(tp=int(tp),fp=int(fp),fn=int(fn),tn=int(tn),
        ap=float(average_precision_score(ty,p)) if valid else None,
        auc=float(roc_auc_score(ty,p)) if valid else None,
        baseline_ap=float(average_precision_score(ty,-tx[:,5])) if valid else None,
        precision=float(tp/(tp+fp)) if tp+fp else None,
        recall=float(tp/(tp+fn)) if tp+fn else None,
        status=('exploratory_only' if min(sum(ty),len(ty)-sum(ty)) < 30
                else 'sampled_window_evaluation') if valid else 'insufficient_test_classes')
    return result,weights


def score_window(values, kind, model):
    """Return an uncalibrated score, not a verified map or probability."""
    if model.get('schema_version') != 1:
        raise ValueError('unsupported model schema')
    x = features(values,kind)
    mean,scale = np.asarray(model['mean']),np.asarray(model['scale'])
    if mean.shape != x.shape or scale.shape != x.shape or not np.isfinite(mean).all() or not np.isfinite(scale).all() or np.any(scale <= 0):
        raise ValueError('invalid model normalization')
    weights,bias = model['weights'],model['bias']
    if len(weights)!=3 or len(bias)!=3:
        raise ValueError('invalid model layer count')
    x = (x-mean)/scale
    for i,(w,b) in enumerate(zip(weights,bias)):
        w,b = np.asarray(w),np.asarray(b)
        out = (32,16,1)[i]
        if w.shape!=(len(x),out) or b.shape!=(out,) or not np.isfinite(w).all() or not np.isfinite(b).all():
            raise ValueError('invalid model layer')
        x = x@w+b
        if i < 2:
            x = np.maximum(x,0)
    if not np.isfinite(x).all():
        raise ValueError('non-finite score')
    return float(1/(1+np.exp(-np.clip(x[0],-700,700))))
