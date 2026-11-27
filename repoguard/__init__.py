"""Backward-compatible import shim for the former RepoGuard package.

New code should import from :mod:`noxwarden`. This package remains available
for one compatibility cycle so existing scripts can migrate without breaking.
"""
from __future__ import annotations

import importlib as _importlib
import sys as _sys

from noxwarden import __version__

for _module in (
    "baseline", "config", "detectors", "files", "ignore",
    "output", "patterns", "policy", "scanner", "staged",
):
    _loaded = _importlib.import_module(f"noxwarden.{_module}")
    _sys.modules[f"{__name__}.{_module}"] = _loaded
    setattr(_sys.modules[__name__], _module, _loaded)

__all__ = ["__version__"]
