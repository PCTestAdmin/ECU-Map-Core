"""Exact, definition-independent candidate evaluation against private truth.

The caller supplies a separately obtained reference set in file offsets.
The metric counts distinct typed hypotheses, not just matching addresses.
"""
from dataclasses import dataclass
import math


@dataclass(frozen=True)
class MapKey:
    data_offset: int
    shape: tuple[int,int]
    datatype: str
    byte_order: str

    def __post_init__(self):
        if type(self.data_offset) is not int or self.data_offset<0 or len(self.shape)!=2 or any(type(n) is not int or n<1 for n in self.shape):
            raise ValueError("invalid map key")
        if self.datatype not in {"uint8","int8","uint16","int16","uint32","int32","float32"}:
            raise ValueError("unsupported datatype")
        if self.byte_order not in {"little","big","not_applicable"}:
            raise ValueError("unsupported byte order")


def candidate_key(row):
    return MapKey(row["data_offset"],tuple(row["shape"]),row["datatype"],row["byte_order"])


def evaluate_analysis(result, truth, *, image_bytes):
    """Strict offset+shape+type+byte-order matching, no tolerance.

    Truth must cover the entire image for a complete-image metric. This
    function cannot verify reference completeness or dataset independence.
    Truncated or region-only results are labeled partial; missing truth
    records count against recall, but false positives per MiB are withheld.
    """
    if type(image_bytes) is not int or image_bytes<=0:
        raise ValueError("positive image size required")
    if result.get("schema_version")!=3 or result.get("address_kind")!="file_offset_bytes":
        raise ValueError("expected SDK v3 file offsets")
    truth=set(truth)
    predicted=set(candidate_key(row) for row in result["candidates"])
    for k in truth|predicted:
        if not isinstance(k,MapKey) or k.data_offset>=image_bytes:
            raise ValueError("invalid reference or candidate offset")
    tp=len(truth&predicted)
    fp=len(predicted-truth)
    fn=len(truth-predicted)
    complete=(result.get("truncated") is False and result.get("requested_range")==[0,image_bytes])
    return {"status":"full_requested_image" if complete else "partial_scan",
            "true_positive":tp,"false_positive":fp,"false_negative":fn,
            "precision":tp/(tp+fp) if tp+fp else None,
            "recall":tp/(tp+fn) if tp+fn else None,
            "false_positives_per_mib":fp/(image_bytes/1048576) if complete else None,
            "duplicate_predictions":len(result["candidates"])-len(predicted),
            "truth_count":len(truth),
            "scope":"exact_typed_payload_shape_not_function"}
