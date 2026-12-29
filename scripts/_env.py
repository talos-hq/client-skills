"""Typed environment access for client-skills scripts.

Every process environment read in non-standalone scripts goes through
:class:`EnvKey`, mirroring ``docs/env.json``. ``scripts/hermes_consent_exec.py``
is copied verbatim to ``/usr/local/libexec/hermes-consent-exec`` and stays
self-contained stdlib-only with an inline mirror of its subset of keys.
"""

from __future__ import annotations

import os
from enum import Enum

__all__ = ["EnvKey", "get_env", "get_env_optional"]


class EnvKey(Enum):
    """Declared environment variable keys (mirrors ``docs/env.json``)."""

    HERMES_CONSENT_HELPER = "HERMES_CONSENT_HELPER"
    LINT_NO_CACHE = "LINT_NO_CACHE"
    SUDO_USER = "SUDO_USER"
    TERM = "TERM"
    LANG = "LANG"
    LC_ALL = "LC_ALL"


def get_env(key: EnvKey, default: str = "") -> str:
    """Return ``os.environ.get(key.value, default)``."""
    return os.environ.get(key.value, default)


def get_env_optional(key: EnvKey) -> str | None:
    """Return ``os.environ.get(key.value)``."""
    return os.environ.get(key.value)
