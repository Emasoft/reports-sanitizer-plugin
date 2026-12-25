"""The shared fixture must keep every test away from the real secrets-shield vault."""

import os
from pathlib import Path


def test_every_test_runs_with_a_temporary_vault(tmp_path: Path) -> None:
    """SECRETS_SHIELD_VAULT_DIR lies under tmp_path in a test that asks for nothing."""
    vault = Path(os.environ["SECRETS_SHIELD_VAULT_DIR"])
    assert vault.resolve().is_relative_to(tmp_path.resolve())
    assert vault.resolve() != tmp_path.resolve()
