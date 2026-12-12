"""Shared host runtime defaults. Explicit CLI paths always take precedence."""

from pathlib import Path


DEFAULT_DATABASE = Path("C:/AEGIS-Runtime/aegis.db")


def default_database() -> Path:
    """Use the established Windows host store, independent of cwd or account."""
    return DEFAULT_DATABASE
