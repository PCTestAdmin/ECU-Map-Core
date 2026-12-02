"""Synthetic Linux subprocess wall-time and peak RSS comparison."""
import hashlib
import json
import resource
import subprocess
import sys
import time
from ecu_map_core.hybrid import hybrid_population


def measure(n,features):
    raw=bytes(range(256))*((4*n+64+255)//256)
    keys=[(4*i,2,8,"uint8","not_applicable") for i in range(n)]
    start=time.perf_counter()
    ordered,x,unsupported=hybrid_population(raw,keys,keys[::2],extract_features=features)
    elapsed=time.perf_counter()-start
    return dict(count=len(ordered),key_digest=hashlib.sha256(repr(ordered).encode()).hexdigest(),
                unsupported=len(unsupported),seconds=elapsed,peak_rss_mib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss/1024,
                feature_bytes=x.nbytes if x is not None else 0)


if __name__=="__main__":
    if len(sys.argv)==3:
        print(json.dumps(measure(int(sys.argv[1]),sys.argv[2]=="ranked")))
    else:
        for n in (1000,40000):
            before,after=[json.loads(subprocess.check_output([sys.executable,__file__,str(n),mode],text=True))
                          for mode in ("ranked","unranked")]
            assert before["key_digest"]==after["key_digest"] and before["unsupported"]==after["unsupported"] and after["feature_bytes"]==0
            print("HYBRID_UNRANKED_PROFILE",n,json.dumps(dict(before=before,after=after)),flush=True)
