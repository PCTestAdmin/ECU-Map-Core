# Distribution and dependency gate

The owner has selected GPL-3.0-only for ECU Map Core and, on 2026-12-01,
confirmed ownership of ECU Studio AI and authorized its use in this project.
This records the owner's permission for their own project contributions;
it is not an independent chain-of-title verification or permission to
relicense third-party material. See the root LICENSE and NOTICE and the
SPDX package metadata. Do not publish a release or
redistribute a combined SDK until copyright ownership, third-party rights,
and distribution obligations have been reviewed.
The reviewed ECU Studio AI dependency is GPL-3.0-only; separate installation
does not by itself resolve compatibility. This document is not legal advice.

Standalone installation has no declared mandatory third-party requirements;
numeric scanning/training features require the learning extra (NumPy >=1.24,
scikit-learn >=1.3); optional code decoding needs Capstone >=5.0.3,<6;
XML definitions need defusedxml >=0.7.1,<1. The headless extra installs
NumPy >=1.24,<3 and defusedxml >=0.7.1,<1, but does not install Studio.
The Studio-backed path needs the reviewed version 1.21.0 from commit
e3ad456416785aa2d9fbaf368428bd6146567b48, installed separately --no-deps
to avoid pulling the GUI dependency. For full SDK experiments use
.[learning,code,definitions,headless]. Python >=3.10 is supported by CI.

The offline-install workflow runs on Linux x86_64 and Windows x86_64 with
CPython 3.12 and uses the hash-locked runtime dependencies in
requirements/offline-linux-py312.lock (taken from the passing v0.36 CI
wheelhouse) and requirements/offline-windows-py312.lock (same pins; hashes
checked against the digests PyPI publishes; pure-Python wheels identical
to the Linux lock). tests/test_dependency_locks.py rejects unhashed or
duplicate pins and version drift between the two locks. It downloads binary wheels with
--require-hashes, builds SDK and pinned Studio source wheels separately
without resolving runtime dependencies, then installs into a fresh
environment with --no-index and --require-hashes for the third-party
runtime dependencies. It checks the pinned package tree and synthetic
recognition. The pinned Studio source must be built from a checkout with
repository line endings (on Windows core.autocrlf=false and core.eol=lf,
because Studio's .gitattributes sets text=auto): the package tree
check compares installed bytes with Git blob hashes, so a wheel built from a
CRLF working tree is a different artifact and is rejected by design.
No wheels are published or uploaded. These are platform-specific
runtime locks, not a universal lock or a bit-for-bit reproducible build:
build tools and locally built source wheels are not hash-locked.
Linux and Windows Python 3.10/3.13 use the SDK test matrix; macOS is not covered by this matrix. Review and
deliberately update both dependency locks together when upgrading. Confirmation of third-party
distribution rights remains a release gate. Never include private data or
trained models.

## Third-party scope and release inventory

The default SDK source package does not vendor the separately installed
Studio package or its bundled calibration datasets. Its optional runtime
libraries are listed in pyproject.toml and the Linux and Windows runtime locks. A combined
wheelhouse, frozen executable or Studio distribution is a different artifact
and requires an artifact-specific inventory of notices, bundled native
libraries, source obligations and applicable licenses.

The pinned Studio baseline includes the following attributed material:

- MS4x Dev Team: 16 unmodified MS41/MS42/MS43 XDF definitions and reduced
  metadata extracts, identified as GPL-3.0 in the upstream recognition data
  notices. Preserve the upstream manifest, license and attribution.
- rusEFI contributors: the pinned open-preset corpus, source files and
  associated structural model. The bundled RUSEFI_LICENSE.txt contains GPLv3
  plus statements about intended off-road land/water use, automotive
  environmental compliance and manned-aircraft approval. Retain the complete
  upstream text and attribution. Do not treat owner permission as resolving
  the interpretation of those third-party terms or as approval of road use.
- Other external definition registries: links and metadata only according
  to upstream ATTRIBUTION.txt; not a grant to redistribute linked files.

Review the pinned upstream notices at:

- https://github.com/PCTestAdmin/ECU-Studio-AI/blob/e3ad456416785aa2d9fbaf368428bd6146567b48/src/ecu_studio/recognition/data/ATTRIBUTION.txt
- https://github.com/PCTestAdmin/ECU-Studio-AI/blob/e3ad456416785aa2d9fbaf368428bd6146567b48/src/ecu_studio/recognition/data/definitions/NOTICE.txt
- https://github.com/PCTestAdmin/ECU-Studio-AI/blob/e3ad456416785aa2d9fbaf368428bd6146567b48/src/ecu_studio/recognition/data/training/NOTICE.txt
- https://github.com/PCTestAdmin/ECU-Studio-AI/blob/e3ad456416785aa2d9fbaf368428bd6146567b48/src/ecu_studio/recognition/data/training/RUSEFI_LICENSE.txt

Owner authorization does not replace third-party license compliance. Prefer
an SDK-only source distribution with separately installed dependencies until
an artifact-specific combined distribution review is complete. No private
firmware, reference data or models are authorized for redistribution here.

## SDK-only artifact gate

The offline workflow now inspects the actual built SDK wheel with
`tools/audit_sdk_wheel.py`. The archive must contain exactly the tracked
package's Python source inventory and expected wheel metadata, with byte-for-byte
source and license/notice checks, GPL-3.0-only SPDX expression, optional-only
runtime requirements and a pure-Python wheel marker. Unexpected files (including
firmware, reference files, private databases, data, models and native binaries)
fail the gate. This is a technical inventory check, not an audit of every
source line for embedded data or a legal clearance for external packages.
The Studio and dependency wheels are not included in this SDK-only audit.

The wheel gate additionally checks every RECORD entry against the exact archive
inventory, SHA-256 digest and byte size, rejects duplicate rows and nonregular
archive members, and has generated negative regression tests. This is not a
legal clearance or a combined dependency-artifact review.

## Locked runtime wheel evidence

Before building SDK and Studio wheels, offline CI now inventories the nine
locked third-party runtime wheels on each supported platform. The audit
checks exact package names, versions and SHA-256 lock digests; reports license
metadata, license/notice file paths and hashes, missing declared license files,
native binary member names and declared dependencies. Missing notice claims
are exposed for human review rather than silently interpreted as clearance.
This inventory is not a full native-library dependency analysis, build-tool
lock or legal determination. No wheelhouse is published. The owner must
review the actual intended distribution artifact before release.

The Studio pin now targets stable 1.21.0 (3 December 2026). Runtime dependency ranges are unchanged. Re-run the SDK, integration and offline wheelhouse gates for the new source tree. No prior combined-distribution clearance is implied by a version bump.

Stable Studio packaging omits two support-matrix generation inputs; the
headless verifier checks the exact 232-file wheel subset or the full 234-file
source inventory and reports the scope. See upstream #61. This is not a
combined artifact license review.
