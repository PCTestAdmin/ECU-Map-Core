"""Strict per-case parity assessment; never borrow another engine's accuracy."""
from dataclasses import dataclass
from .benchmark import candidate_key


@dataclass(frozen=True)
class ParityPolicy:
    min_lineages: int=4
    min_truth_per_case: int=30
    max_recall_loss: float=0.0
    max_precision_loss: float=0.0

    def __post_init__(self):
        if self.min_lineages<2 or self.min_truth_per_case<1 or not 0<=self.max_recall_loss<=1 or not 0<=self.max_precision_loss<=1:
            raise ValueError("invalid parity policy")


def compare_case(core,studio,truth,*,lineage,reference_complete=False,
                 independent=False):
    """Compare exact typed keys against the same digest-bound reference.

    Input documents have normalized candidate keys; Studio's raw map records
    must first be normalized. This measures location, shape and type only,
    not axes, names, scaling, functional grouping, or speed.
    """
    digest=truth.get("firmware_sha256")
    if not isinstance(digest,str) or len(digest)!=64 or any(c not in "0123456789abcdef" for c in digest):
        raise ValueError("invalid reference digest")
    for doc in (core,studio,truth):
        if doc.get("address_kind")!="file_offset_bytes" or doc.get("firmware_sha256")!=digest:
            raise ValueError("inconsistent image or address kind")
    if not isinstance(lineage,str) or not lineage.strip():
        raise ValueError("explicit lineage required")
    truth_keys={candidate_key(r) for r in truth["candidates"]}
    core_keys={candidate_key(r) for r in core["candidates"]}
    studio_keys={candidate_key(r) for r in studio["candidates"]}
    def measure(keys):
        hit=len(keys&truth_keys)
        return {"hits":hit,"predictions":len(keys),"recall":hit/len(truth_keys) if truth_keys else None,
                "precision":hit/len(keys) if reference_complete and keys else None}
    return {"lineage":lineage,"firmware_sha256":digest,"truth_count":len(truth_keys),
            "reference_complete":reference_complete is True,"independent":independent is True,
            "core_independent":core.get("backend")!="external_ecu_studio_reference" and core.get("independent_core") is True,
            "core_truncated":core.get("truncated") is not False,
            "studio_truncated":studio.get("truncated") is not False,
            "core":measure(core_keys),"studio":measure(studio_keys),
            "studio_hits_missing_in_core":len((studio_keys&truth_keys)-core_keys),
            "core_only_reference_hits":len((core_keys&truth_keys)-studio_keys)}


def parity_gate(cases,policy=None):
    """Fail closed on incomplete, duplicated, unreviewed or partial evaluations.

    Caller attests lineage independence and truth completeness. This does not
    prove either, nor does it grant production approval. A pass is scoped
    strictly to the exact typed-key benchmark on the supplied cases.
    """
    cfg=policy or ParityPolicy()
    rows=list(cases)
    errors=[]
    if len({r["lineage"] for r in rows})<cfg.min_lineages:
        errors.append("insufficient_independent_lineages")
    if len({r["firmware_sha256"] for r in rows})!=len(rows):
        errors.append("duplicate_images")
    for i,r in enumerate(rows):
        reasons=[]
        if not r["reference_complete"] or not r["independent"]:
            reasons.append("reference_or_independence_not_attested")
        if not r["core_independent"]:
            reasons.append("external_backend_or_unknown_origin")
        if r["core_truncated"] or r["studio_truncated"]:
            reasons.append("partial_scan")
        if r["truth_count"]<cfg.min_truth_per_case:
            reasons.append("insufficient_truth")
        for key,loss in (("recall",cfg.max_recall_loss),("precision",cfg.max_precision_loss)):
            a,b=r["core"][key],r["studio"][key]
            if a is None or b is None or a+loss+1e-12<b:
                reasons.append(key+"_below_reference")
        if reasons:
            errors.append({"case_index":i,"reasons":reasons})
    return {"status":"typed_geometry_parity_on_supplied_cases" if not errors else "not_demonstrated",
            "cases":len(rows),"lineages":len({r["lineage"] for r in rows}),
            "failures":errors,"full_capability_parity":False}
