"""Isolated account layout for mailbox and native bridge tests."""

from pathlib import Path
from types import SimpleNamespace

import pytest

from aegis_core import team_mailbox_store as store_module
from aegis_core.workspace.layout import UserLayout


@pytest.fixture(autouse=True)
def owner_plane(tmp_path_factory, monkeypatch):
    layout = UserLayout(tmp_path_factory.mktemp("mailbox-owner"))
    layout.aegis_dir.mkdir(mode=0o700)

    class IsolatedLayout(UserLayout):
        def __init__(self, home):
            if Path(home) != layout.home:
                raise AssertionError("test attempted to reach a real account home")
            super().__init__(home)

        @classmethod
        def current(cls):
            return layout

    monkeypatch.setattr(store_module, "UserLayout", IsolatedLayout)
    monkeypatch.setattr(store_module, "pwd", SimpleNamespace(
        getpwuid=lambda uid: SimpleNamespace(pw_dir=str(layout.home))))
    return layout.aegis_dir
