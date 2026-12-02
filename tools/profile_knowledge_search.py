"""Reproducible synthetic scalar/vectorized retrieval microbenchmark."""
from pathlib import Path
import sys
import time
import json
import statistics
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tests"))
from test_knowledge_similarity import example
from ecu_map_core.knowledge_similarity import SimilarityIndex
from ecu_map_core.semantic import fingerprint


def main():
    rows=[]
    for i in range(4096):
        e=example(8+i%5,i//5,i%2)
        rows.append(dict(id=i,image_sha256=str(i),group="synthetic",name="name_"+str(i%32),
                         fingerprint=fingerprint(e),example=e))
    t=time.perf_counter();idx=SimilarityIndex(rows,profile="benchmark");build=time.perf_counter()-t
    queries=[example(8+i%5,i*13+1,i%2) for i in range(8)]
    def run(engine):
        start=time.perf_counter()
        out=[idx.search(q,group="synthetic",engine=engine) for q in queries]
        return time.perf_counter()-start,out
    scalar=[];vector=[]
    for _ in range(3):
        t,a=run("scalar");u,b=run("vectorized")
        for x,y in zip(a,b):
            assert (x["status"],x["name_hypothesis"],x["compared"])==(y["status"],y["name_hypothesis"],y["compared"])
            assert [r["observation_id"] for r in x["alternatives"]]==[r["observation_id"] for r in y["alternatives"]]
            assert all(abs(p["distance"]-q["distance"])<1e-12 for p,q in zip(x["alternatives"],y["alternatives"]))
        scalar.append(t);vector.append(u)
    s,v=statistics.median(scalar),statistics.median(vector)
    print("KNOWLEDGE_SEARCH_PROFILE",json.dumps(dict(rows=len(rows),queries=len(queries),repetitions=3,
          index_build_seconds=build,scalar_seconds=s,vectorized_seconds=v,speedup=s/v,
          matching_outputs=True),sort_keys=True),flush=True)


if __name__=="__main__":main()
