import os

import pytest


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch):
    for key in list(os.environ):
        if key.startswith('LDAP_'):
            monkeypatch.delenv(key)
