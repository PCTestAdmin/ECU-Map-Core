# Distribution and dependency gate

The owner has selected GPL-3.0-only for ECU Map Core. See the root LICENSE
and NOTICE and the SPDX package metadata. Do not publish a release or
redistribute a combined SDK until copyright ownership, third-party rights,
and distribution obligations have been reviewed.
The reviewed ECU Studio AI dependency is GPL-3.0-only; separate installation
does not by itself resolve compatibility. This document is not legal advice.

Standalone installation has no declared mandatory third-party requirements;
numeric scanning/training features require the learning extra (NumPy >=1.24,
scikit-learn >=1.3); optional code decoding needs Capstone >=5.0.3,<6;
XML definitions need defusedxml >=0.7.1,<1. The headless extra installs
NumPy >=1.24,<3 and defusedxml >=0.7.1,<1, but does not install Studio.
The Studio-backed path needs the reviewed version 1.21.0-rc2 from commit
0df29ee6360f2efdfd195a058966ae7586e4c29c, installed separately --no-deps
to avoid pulling the GUI dependency. For full SDK experiments use
.[learning,code,definitions,headless]. Python >=3.10 is supported by CI.

The offline-install workflow builds a temporary wheelhouse on the runner,
records hashes, then installs into a fresh environment with --no-index and
--only-binary=:all:. It tests the pinned package tree and synthetic recognition.
No wheels are published or uploaded. This tests an offline installation from
the exact artifacts resolved during one job; it is not yet a cross-run
dependency lock or signed reproducible distribution. Those and confirmation of third-party distribution rights remain release gates. Never include private data or trained models.
