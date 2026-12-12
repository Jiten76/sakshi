"""Sakshi: supervised-run attestation.

Prove that one supervised autonomous agent run stayed inside its approved
scope, using logs the agent could not write. This is the portfolio's Attest
layer. The build contract is reviews/SAKSHI_SPEC.md; this package follows it.

Stage 2 (shipped here): the benign fixture and the six preflight checks.
Later stages add the reconciler, stop verification, and the evidence pack.
"""

__version__ = "0.1.0.dev0"
