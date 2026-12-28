"""Headless ECU map discovery and learned classification, APIs v1, v2 and v3."""
from .core import Candidate, ScanConfig, ScanResult, scan, FeatureModel

__all__ = ["Candidate", "ScanConfig", "ScanResult", "scan", "FeatureModel"]
from .layouts import LayoutSpec, LayoutCandidate, LayoutScanResult, PROFILES, scan_layouts

__all__ += ["LayoutSpec", "LayoutCandidate", "LayoutScanResult", "PROFILES", "scan_layouts"]
__version__ = "0.52.0"

from .sdk import analyze
__all__ += ["analyze"]

from .code_evidence import CodeEvidence
__all__ += ["CodeEvidence"]

from .geometry import GeometryConfig, search_anchored_geometry
__all__ += ["GeometryConfig", "search_anchored_geometry"]

from .tricore import scan_tricore
from .fusion import fuse_candidates
__all__ += ["scan_tricore", "fuse_candidates"]

from .axis_links import AxisProfile, link_axes
__all__ += ["AxisProfile", "link_axes"]

from .surfaces import SurfaceConfig, search_surfaces
from .transfer import transfer_names
__all__ += ["SurfaceConfig", "search_surfaces", "transfer_names"]

from .legacy_refs import scan_legacy_refs
from .pipeline import analyze_full
from .parity import ParityPolicy, compare_case, parity_gate
__all__ += ["scan_legacy_refs", "analyze_full", "ParityPolicy", "compare_case", "parity_gate"]

from .architecture import detect_architecture
from .regions import inspect_regions, annotate_candidates
from .layouts import extended_record_profiles
__all__ += ["detect_architecture", "inspect_regions", "annotate_candidates", "extended_record_profiles"]

from .definitions import import_csv, import_xdf, import_romraider, decode_definition
__all__ += ["import_csv", "import_xdf", "import_romraider", "decode_definition"]

from .tricore_flow import scan_tricore_flow
from .lookup import LookupContract, recover_lookup_maps
__all__ += ["scan_tricore_flow", "LookupContract", "recover_lookup_maps"]

from .studio_backend import recognize
__all__ += ["recognize"]


def recognize_hybrid(*args, **kwargs):
    """Optional combined Studio and independent recognition (NumPy required)."""
    from .hybrid import recognize_hybrid as run
    return run(*args, **kwargs)

__all__ += ["recognize_hybrid"]


def transfer_anchored_records(*args, **kwargs):
    from .anchor_transfer import transfer_anchored_records as run
    return run(*args, **kwargs)

def compare_anchor_hypotheses(*args, **kwargs):
    from .anchor_transfer import compare_anchor_hypotheses as run
    return run(*args, **kwargs)

__all__ += ["transfer_anchored_records", "compare_anchor_hypotheses"]


def recognize_constant_blocks(*args, **kwargs):
    from .constant_blocks import recognize_constant_blocks as run
    return run(*args, **kwargs)

def constant_block_evidence(*args, **kwargs):
    from .constant_blocks import constant_block_evidence as run
    return run(*args, **kwargs)

__all__ += ["recognize_constant_blocks", "constant_block_evidence"]


def fit_axis_ranker(*args, **kwargs):
    from .axis_ranker import fit_axis_ranker as run
    return run(*args, **kwargs)

__all__ += ["fit_axis_ranker"]


def special_record_evidence(*args, **kwargs):
    from .special_discovery import special_record_evidence as run
    return run(*args, **kwargs)

__all__ += ["special_record_evidence"]


def discover_named_templates(*args, **kwargs):
    from .template_bank import discover_named_templates as run
    return run(*args, **kwargs)


def search_reference_bank(*args, **kwargs):
    from .template_bank import search_reference_bank as run
    return run(*args, **kwargs)

__all__ += ["discover_named_templates", "search_reference_bank"]


def transfer_linked_records(*args, **kwargs):
    from .linked_transfer import transfer_linked_records as run
    return run(*args, **kwargs)

__all__ += ["transfer_linked_records"]


from .reference_inventory import ingest_reference_inventory

def align_linked_records(*args, **kwargs):
    from .landmark_alignment import align_linked_records as run
    return run(*args, **kwargs)


def recognize_reference_library(*args, **kwargs):
    from .reference_library import recognize_reference_library as run
    return run(*args, **kwargs)

__all__ += ["ingest_reference_inventory", "align_linked_records", "recognize_reference_library"]


def rank_reference_sources(*args, **kwargs):
    from .family_intelligence import rank_reference_sources as run
    return run(*args, **kwargs)


def fit_family_profiles(*args, **kwargs):
    from .family_profiles import fit_family_profiles as run
    return run(*args, **kwargs)


def scan_family_profiles(*args, **kwargs):
    from .family_profiles import scan_family_profiles as run
    return run(*args, **kwargs)


def recognize_code_descriptors(*args, **kwargs):
    from .code_descriptors import recognize_code_descriptors as run
    return run(*args, **kwargs)


def recognize_family_evidence(*args, **kwargs):
    from .family_evidence import recognize_family_evidence as run
    return run(*args, **kwargs)

__all__ += ["rank_reference_sources", "fit_family_profiles", "scan_family_profiles", "recognize_code_descriptors", "recognize_family_evidence"]


def fit_hybrid_ensemble(*args, **kwargs):
    from .hybrid_ensemble import fit_hybrid_ensemble as run
    return run(*args, **kwargs)

__all__ += ["fit_hybrid_ensemble"]


def fit_code_ranker(*args, **kwargs):
    from .code_ranker import fit_code_ranker as run
    return run(*args, **kwargs)


def rank_code_descriptors(*args, **kwargs):
    from .code_ranker import rank_code_descriptors as run
    return run(*args, **kwargs)


def recognize_code_ranked(*args, **kwargs):
    from .code_ranker import recognize_code_ranked as run
    return run(*args, **kwargs)

__all__ += ["fit_code_ranker", "rank_code_descriptors", "recognize_code_ranked"]


def discover_similar_records(*args, **kwargs):
    from .similar_records import discover_similar_records as run
    return run(*args, **kwargs)

__all__ += ["discover_similar_records"]


def discover_adaptive_records(*args, **kwargs):
    from .similar_records import discover_adaptive_records as run
    return run(*args, **kwargs)

__all__ += ["discover_adaptive_records"]


def fit_function_namer(*args, **kwargs):
    from .function_namer import fit_function_namer as run
    return run(*args, **kwargs)


def predict_function_name(*args, **kwargs):
    from .function_namer import predict_function_name as run
    return run(*args, **kwargs)


def evaluate_function_namer(*args, **kwargs):
    from .function_namer import evaluate_function_namer as run
    return run(*args, **kwargs)


def name_mapped_candidates(*args, **kwargs):
    from .function_namer import name_mapped_candidates as run
    return run(*args, **kwargs)

__all__ += ["fit_function_namer", "predict_function_name", "evaluate_function_namer", "name_mapped_candidates"]


def build_naming_context(*args, **kwargs):
    from .context_namer import build_naming_context as run
    return run(*args, **kwargs)

__all__ += ["build_naming_context"]


def fit_context_namer(*args, **kwargs):
    from .context_namer import fit_context_namer as run
    return run(*args, **kwargs)

__all__ += ["fit_context_namer"]


def predict_context_name(*args, **kwargs):
    from .context_namer import predict_context_name as run
    return run(*args, **kwargs)

__all__ += ["predict_context_name"]


def name_context_candidates(*args, **kwargs):
    from .context_namer import name_context_candidates as run
    return run(*args, **kwargs)

__all__ += ["name_context_candidates"]


def evaluate_context_namer(*args, **kwargs):
    from .context_namer import evaluate_context_namer as run
    return run(*args, **kwargs)

__all__ += ["evaluate_context_namer"]


def recover_inline_layouts(*args, **kwargs):
    from .inline_layouts import recover_inline_layouts as run
    return run(*args, **kwargs)

__all__ += ["recover_inline_layouts"]


def prepare_context_training(*args, **kwargs):
    from .context_namer import prepare_context_training as run
    return run(*args, **kwargs)

__all__ += ["prepare_context_training"]


def recognize_function_names(*args, **kwargs):
    from .function_fusion import recognize_function_names as run
    return run(*args, **kwargs)

__all__ += ["recognize_function_names"]


def evaluate_fused_inventory(*args, **kwargs):
    from .function_fusion import evaluate_fused_inventory as run
    return run(*args, **kwargs)

__all__ += ["evaluate_fused_inventory"]


def KnowledgeBase(*args, **kwargs):
    """Open the optional local calibration knowledge store (NumPy required)."""
    from .knowledge import KnowledgeBase as open_store
    return open_store(*args, **kwargs)

__all__ += ["KnowledgeBase"]


def prioritize_review(*args, **kwargs):
    from .knowledge_similarity import prioritize_review as run
    return run(*args, **kwargs)

__all__ += ["prioritize_review"]


def fit_layout_catalog(*args, **kwargs):
    from .layout_catalog import fit_layout_catalog as run
    return run(*args, **kwargs)


def scan_layout_catalog(*args, **kwargs):
    from .layout_catalog import scan_layout_catalog as run
    return run(*args, **kwargs)

__all__ += ["fit_layout_catalog", "scan_layout_catalog"]


def expand_layout_catalog(*args, **kwargs):
    from .layout_catalog import expand_layout_catalog as run
    return run(*args, **kwargs)

__all__ += ["expand_layout_catalog"]


def layout_population_features(*args, **kwargs):
    from .staged_selection import layout_population_features as run
    return run(*args, **kwargs)


def rank_staged_candidates(*args, **kwargs):
    from .staged_selection import rank_staged_candidates as run
    return run(*args, **kwargs)

__all__ += ["layout_population_features", "rank_staged_candidates"]


def transfer_neighborhood_records(*args, **kwargs):
    from .neighborhood_transfer import transfer_neighborhood_records as run
    return run(*args, **kwargs)

__all__ += ["transfer_neighborhood_records"]


def fuse_neighborhood_transfers(*args, **kwargs):
    from .reference_consensus import fuse_neighborhood_transfers as run
    return run(*args, **kwargs)

__all__ += ["fuse_neighborhood_transfers"]


def fit_precision_ranker(*args, **kwargs):
    from .hybrid_precision import fit_precision_ranker as run
    return run(*args, **kwargs)


def calibrate_hybrid_precision(*args, **kwargs):
    from .hybrid_precision import calibrate_hybrid_precision as run
    return run(*args, **kwargs)


def evaluate_hybrid_precision(*args, **kwargs):
    from .hybrid_precision import evaluate_hybrid_precision as run
    return run(*args, **kwargs)

__all__ += ["fit_precision_ranker", "calibrate_hybrid_precision", "evaluate_hybrid_precision"]


def precision_population(*args, **kwargs):
    from .hybrid_precision import precision_population as run
    return run(*args, **kwargs)

__all__ += ["precision_population"]


def prepare_precision_training(*args, **kwargs):
    from .hybrid_precision import prepare_precision_training as run
    return run(*args, **kwargs)


def fit_hybrid_precision_from_references(*args, **kwargs):
    from .hybrid_precision import fit_hybrid_precision_from_references as run
    return run(*args, **kwargs)


def benchmark_hybrid_precision(*args, **kwargs):
    from .hybrid_precision import benchmark_hybrid_precision as run
    return run(*args, **kwargs)

__all__ += ["prepare_precision_training", "fit_hybrid_precision_from_references", "benchmark_hybrid_precision"]


def rank_precision_review(*args, **kwargs):
    from .hybrid_precision import rank_precision_review as run
    return run(*args, **kwargs)

__all__ += ["rank_precision_review"]


def recover_headerless_gaps(*args, **kwargs):
    from .headerless_gaps import recover_headerless_gaps as run
    return run(*args, **kwargs)

__all__ += ["recover_headerless_gaps"]


from .external_axis_recovery import ExternalAxisProfile, recover_external_axes, recover_mapped_external_axes

__all__ += ["ExternalAxisProfile", "recover_external_axes", "recover_mapped_external_axes"]


def recover_headerless_chains(*args, **kwargs):
    from .headerless_chains import recover_headerless_chains as run
    return run(*args, **kwargs)

__all__ += ["recover_headerless_chains"]


def recover_partial_headerless_chains(*args, **kwargs):
    from .partial_chains import recover_partial_headerless_chains as run
    return run(*args, **kwargs)

__all__ += ["recover_partial_headerless_chains"]


def layout_rank_features(*args, **kwargs):
    from .layout_ranker import layout_rank_features as run
    return run(*args, **kwargs)


def prepare_layout_training(*args, **kwargs):
    from .layout_ranker import prepare_layout_training as run
    return run(*args, **kwargs)


def fit_layout_ranker(*args, **kwargs):
    from .layout_ranker import fit_layout_ranker as run
    return run(*args, **kwargs)


def score_layout_candidates(*args, **kwargs):
    from .layout_ranker import score_layout_candidates as run
    return run(*args, **kwargs)


def recognize_ranked_layouts(*args, **kwargs):
    from .layout_ranker import recognize_ranked_layouts as run
    return run(*args, **kwargs)

__all__ += ["layout_rank_features", "prepare_layout_training", "fit_layout_ranker", "score_layout_candidates", "recognize_ranked_layouts"]


def recognize_unified(*args, **kwargs):
    from .unified import recognize_unified as run
    return run(*args, **kwargs)

__all__ += ["recognize_unified"]


def recover_mapped_lookups(*args, **kwargs):
    from .mapped_lookup import recover_mapped_lookups as run
    return run(*args, **kwargs)

__all__ += ["recover_mapped_lookups"]


def map_dna(*args, **kwargs):
    from .map_dna import map_dna as run
    return run(*args, **kwargs)


def compare_map_dna(*args, **kwargs):
    from .map_dna import compare_map_dna as run
    return run(*args, **kwargs)

__all__ += ["map_dna", "compare_map_dna"]

def fit_recognition_profiles(*args, **kwargs):
    from .intelligent_recognition import fit_recognition_profiles as run
    return run(*args, **kwargs)


def review_intelligent_candidates(*args, **kwargs):
    from .intelligent_recognition import review_intelligent_candidates as run
    return run(*args, **kwargs)


def axis_fingerprint(*args, **kwargs):
    from .structural_evidence import axis_fingerprint as run
    return run(*args, **kwargs)


def compare_axis_fingerprints(*args, **kwargs):
    from .structural_evidence import compare_axis_fingerprints as run
    return run(*args, **kwargs)


def surface_evidence(*args, **kwargs):
    from .structural_evidence import surface_evidence as run
    return run(*args, **kwargs)


def fit_affine_scaling(*args, **kwargs):
    from .structural_evidence import fit_affine_scaling as run
    return run(*args, **kwargs)


__all__ += ["fit_recognition_profiles", "review_intelligent_candidates", "axis_fingerprint",
            "compare_axis_fingerprints", "surface_evidence", "fit_affine_scaling"]
