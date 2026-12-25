"""Shared pytest setup: every test runs with a temporary secrets-shield vault."""

from pathlib import Path

import pytest


# WHY autouse, for every test: a redaction stores the original values in a vault, and HOME does not move it (vault.ts asks
# the system for the account home), so a test could write into the developer's real vault. The core accepts this variable
# only for a folder inside the system temp folder, where tmp_path is, and fails on any other value.
@pytest.fixture(autouse=True)
def temporary_vault(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECRETS_SHIELD_VAULT_DIR", str(tmp_path / "secrets-shield-vault"))
