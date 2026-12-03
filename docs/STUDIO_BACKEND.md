# Actual ECU Studio recognition backend (v0.21)

The primary recognition API calls the actual ECU Studio AI
scan_calibration_candidates() function, not an approximation and not
the old independent candidate generator. ECU Map Core is still a
separate headless SDK, not an extension installed into ECU Studio.
No upstream repository, implementation or data has been modified.

## Local installation

The reviewed baseline is ECU Studio AI 1.21.0 Stable (GPL-3.0-only), commit
e3ad456416785aa2d9fbaf368428bd6146567b48. In a dedicated virtual environment:

    python -m pip install .
    python -m pip install "numpy>=1.24,<3" "defusedxml>=0.7.1,<1"
    python -m pip install --no-deps "ecu-studio-ai @ git+https://github.com/PCTestAdmin/ECU-Studio-AI.git@e3ad456416785aa2d9fbaf368428bd6146567b48"

The last command requires Git and network access at setup time. Alternatively
install from a trusted local checkout of that commit with --no-deps.
This deliberately installs only the headless dependencies; the upstream
package metadata lists PySide6 for its GUI, which is not started or needed
by the tested recognition path. The SDK checks the installed package version and reports PEP 610 recorded VCS origin when available. The comparison target is not a verified installed commit. `require_recorded_pin=True` rejects absent or mismatched VCS metadata; local checkout installs may have unknown origin. Metadata alone is not cryptographic build attestation. For parity use `require_verified_source=True` to check the exact installed inventory against the 234-file public Git blob manifest, including packaged recognition data. The stable source wheel omits exactly two support-matrix generator inputs (`recognition/data/support/catalog.json` and `measurements.json`; [upstream #61](https://github.com/PCTestAdmin/ECU-Studio-AI/issues/61)). The verified wheel scope therefore contains 232 files; a complete 234-file source checkout is also accepted. Both omissions must occur together; missing runtime metadata, a partial omission, modified content or unexpected files still fail closed. The result explicitly reports `verification_scope` and `known_wheel_omissions`. This verifies on-disk source identity, not dependency versions, loaded process state or a signed reproducible build. All other missing, changed or unexpected files fail closed in strict mode. The read-only postcondition checks actual materialized bytes and dirty-byte count.
The local parity tool tools/compare_studio.py requires the verified package tree and checks the actual image after scanning. No runtime download, fallback or automatic update.

## Recognition

    from pathlib import Path
    from ecu_map_core import recognize

    result = recognize(Path("original.bin").read_bytes())
    for m in result["candidates"]:
        print(m["data_offset"], m["shape"], m["name"])

Or use the same API through a local process from another language:

    ecu-map-recognize original.bin
    ecu-map-recognize original.bin --blind

Bundled upstream definitions are enabled by default, matching the upstream
scanner default. For blind measurements disable them with
recognize(data, use_definitions=False) or --blind. Raw exploratory 32-bit
candidates and experimental flow metadata are opt-in. Results preserve
the upstream candidate list and each original record in "upstream", plus
normalized file offsets, shape, type, storage order, stride, axis references,
architecture/profile, and function hypotheses. No additional ranking model
filters or removes the upstream results. The output marks independent_core
false. No verified function claim is made; upstream names and scale fields
retain their original provenance. Truncation is unknown rather than asserting
exhaustive search when the upstream scanner applies its candidate limits.

The prior analyze(), analyze_full(), and discover_ranked() APIs remain
available for independent research and backward compatibility. Their
private models were trained on different candidate populations; they are
not applied to the upstream results by default. New learning layers must
be evaluated against this actual baseline before changing the selected list.

## Validation and licensing

The dedicated CI job checks out the pinned public upstream code and compares
the complete original records returned by recognize() with a direct call
on synthetic firmware, with and without bundled definitions. This verifies
the integration path, not the correctness of every map or real-ECU recall.
Real private evaluation must be performed locally and kept outside Git.

ECU Map Core and the separately installed upstream ECU Studio AI baseline
are licensed GPL-3.0-only. See the root LICENSE and NOTICE.
Use of the upstream engine is a runtime dependency of recognize(), not an
independent reimplementation. GPL-3.0-only licensing obligations apply;
before distributing a combined product or embedding it in proprietary
software, review license compatibility or obtain appropriate permissions
from the rightsholders. Separate installation is not a guarantee of license
compatibility. No GUI, editing or flashing feature is part of this API.
No private firmware, definitions, model weights or benchmark measurements
are included.
