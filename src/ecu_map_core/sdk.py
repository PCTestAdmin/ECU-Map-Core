"""Headless SDK combining independent structural and learned evidence."""
from hashlib import sha256
from .core import ScanConfig
from .layouts import PROFILES, scan_layouts

_TYPES = {"uint8":"UBYTE","int8":"SBYTE","uint16":"UWORD","int16":"SWORD",
          "uint32":"ULONG","int32":"SLONG","float32":"FLOAT32_IEEE"}


def analyze(data, *, profiles=None, config=None, detection_model=None,
            semantic_model=None, reference_index=None, max_attempts=100000,
            allow_descending=False, allow_constant=False, code_evidence=None):
    """Return versioned JSON-compatible hypotheses from one SDK entry point.

    Models/index are optional and local. A raw firmware scan has no reliable
    physical scaling, so units/factors remain unknown even on reference hits.
    No score fusion or probability claims; no firmware writes or networking.
    """
    if code_evidence is not None:
        from .code_evidence import CodeEvidence
        if not isinstance(code_evidence, CodeEvidence):
            raise TypeError('CodeEvidence required')
        code_evidence.verify_image(data)
    if profiles is None:
        profiles = (PROFILES["u16_counts_inline_xy_u16"],)
    result = scan_layouts(data, profiles, config or ScanConfig(),
                          max_attempts=max_attempts,
                          allow_descending=allow_descending, allow_constant=allow_constant)
    rows = []
    for c in result.candidates:
        row = c.to_dict()
        axes = (c.x,c.y) if c.y else (c.x,)
        kind = _TYPES[c.layout.value_type]
        example = {"axes":axes,"values":c.values,"datatype":kind,"storage_order":"ROW_DIR"}
        row["detection"] = {"status":"not_requested","score":None}
        row["semantic"] = {"status":"not_requested","topic":None,"score":None}
        row["reference"] = {"status":"not_requested","name":None,"alternatives":[],
                            "verified_function":False}
        if detection_model is not None:
            if 4 <= len(c.values) <= 4096:
                from .learning import score_window
                row["detection"] = {"status":"uncalibrated_score",
                                    "score":score_window(c.values, kind, detection_model)}
            else:
                row["detection"]["status"] = "unsupported_shape"
        if semantic_model is not None:
            if 4 <= len(c.values) <= 4096:
                from .semantic import predict_topic
                row["semantic"] = predict_topic(example, semantic_model)
            else:
                row["semantic"]["status"] = "unsupported_shape"
        if reference_index is not None:
            row["reference"] = reference_index.identify(example)
        row["physical"] = {"status":"unknown_without_matched_definition",
                           "axes":None,"unit":None,"factor":None,"offset":None}
        row["code"] = (code_evidence.describe(c) if code_evidence is not None else
                       {"status":"not_requested","references":[],"verified_function":False})
        row["verified_function"] = False
        rows.append(row)
    from .code_evidence import link_shared_functions
    return {"schema_version":3,"firmware_sha256":sha256(data).hexdigest(),"code_groups":link_shared_functions(rows),"address_kind":"file_offset_bytes",
            "requested_range":list(result.requested_range),"layouts":list(result.layouts),
            "attempts":result.attempts,"truncated":result.truncated,
            "stop_reason":result.stop_reason,"stopped_at":result.stopped_at,
            "candidates":rows}
