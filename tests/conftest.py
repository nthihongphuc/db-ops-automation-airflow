"""Shared pytest fixtures for synthetic multi-DBMS test scenarios."""

from __future__ import annotations

import pytest

from src.config import ThresholdsConfig, load_thresholds


@pytest.fixture(scope="session")
def thresholds() -> ThresholdsConfig:
    """Load the repository's default config/thresholds.yaml."""
    return load_thresholds()
