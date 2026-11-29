# Contextual ranking and exact-context transfer (v0.20)

The broad packed-record catalog contains 66 generic layout profiles,
including independent X/Y datatypes and padded byte-axis curves.
The previous catalog remains available. The expanded mode retains
constant payloads and repeated nonconstant monotone axes.

Schema-2 rank models append eight candidate-population features to the
38 previous payload/context features. The additional features describe
same-start and same-end competition, local density, overlapping starts,
and gaps to nearby candidate boundaries. They require the complete,
sorted, unique population of a mapped segment under the same discovery
configuration used during training. They are not map identities or
confidence probabilities. An incomplete contextual scan is rejected.
Schema-1 models remain supported.

    from ecu_map_core.fast_scan import broad_profiles, scan_inline_keys
    from ecu_map_core.ranking import candidate_features, context_features, fit_ranker, discover_ranked
    keys, diag = scan_inline_keys(raw, profiles=broad_profiles(),
        allow_constant=True, allow_repeated=True, allow_descending=True)
    if diag["truncated"]:
        raise ValueError("incomplete population")
    keys, base = candidate_features(raw, keys)
    x = context_features(keys, base)
    model = fit_ranker(x, private_reviewed_match_labels, context=True)
    result = discover_ranked(other_raw, model, threshold=.5)

Compare grouped held-out measurements at multiple thresholds. Higher
coverage may reduce reference agreement. Do not replace a production
operating point merely because a wider candidate search finds more
reference keys. Exact duplicate features and related software revisions
can distort generalization estimates.

## Separate reference-assisted mode

    from ecu_map_core.context_transfer import mapped_digest, transfer_exact_records

The source and target each consist of explicit (base_address, bytes)
segments. Source definitions bind to mapped_digest(source_segments)
via image_sha256 and address_kind="mapped_addresses". Each packed
reviewed record supplies address, shape, datatype, byte_order, name and
storage_order. The caller explicitly attests the same software lineage.
The algorithm searches for unchanged payload plus adaptive 16–512-byte
flanks, unique across both complete mapped images, without joining holes.
It returns typed and named hypotheses, not validated function semantics,
physical scaling or axis links. It does not recognize changed payloads.
This is reference transfer, not autonomous detection.

No private firmware, definitions, addresses, image digests, learned
weights or measurements are published. No changes to ECU Studio AI.
