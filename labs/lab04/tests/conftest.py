"""Спільні фікстури pytest для ізоляції середовища та заборони мережі."""

import pytest


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Видалити NVD_API_KEY і заборонити справжні мережеві запити Requests."""
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.delattr("requests.sessions.Session.request")
