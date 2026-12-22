"""MANTIS — Post-Quantum Encrypted Personal Drive on Solana + Arweave."""

from __future__ import annotations

import sys
from pathlib import Path

__version__ = "0.3.0"

# Ensure sibling modules inside the mantis package resolve identically whether
# launched from a git checkout or installed into site-packages via pip / pipx.
_PKG_DIR = str(Path(__file__).resolve().parent)
if _PKG_DIR not in sys.path:
    sys.path.insert(0, _PKG_DIR)
