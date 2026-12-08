"""Pytest configuration and fixtures for DirSrv MCP tests.

Following FastMCP testing patterns:
- Fixtures create reusable server configurations
- Clients are NOT opened in fixtures (per FastMCP guidelines)
- Tests use in-memory transport via Client(server) pattern
"""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import patch

import pytest

from ldap_assistant_mcp.config.loader import load_config
from ldap_assistant_mcp.dirsrv_mcp.server import DirSrvMCP
from ldap_assistant_mcp.core import LDAPAuthMethod, LDAPServerConfig


@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(items):
    """Catch missing integration prerequisites before marker deselection or skips."""
    if os.environ.get("LDAP_MCP_REQUIRE_LIVE") == "1":
        inventory = os.environ.get("LDAP_SERVERS_CONFIG")
        if not inventory or not Path(inventory).is_file():
            raise pytest.UsageError("Live CI requires an existing LDAP_SERVERS_CONFIG file.")

    integration_fixtures = {
        "dirsrv_multiserver", "dirsrv_anonymous_server", "local_dirsrv_server",
        "local_multiserver_config", "offline_integration_server",
    }
    for item in items:
        if integration_fixtures.intersection(item.fixturenames) and not item.get_closest_marker("live"):
            raise pytest.UsageError(f"{item.nodeid} requires the live marker")


@pytest.fixture(scope="session")
def integration_inventory():
    """Capture the runner's inventory for tests that explicitly request it."""
    return os.environ.get("LDAP_SERVERS_CONFIG")


@pytest.fixture(autouse=True)
def isolate_inventory(monkeypatch, integration_inventory):
    # Synthetic and single-server fixtures must not merge the CI inventory.
    monkeypatch.delenv("LDAP_SERVERS_CONFIG", raising=False)


@pytest.fixture
def mock_env():
    """Ensure the LDAP connection environment variables are always defined.

    These can be overridden by setting real environment variables before running tests.
    Note: LDAP_MCP_EXPOSE_SENSITIVE_DATA=true is set by default so existing tests
    get full data access. Privacy-specific tests override this in their own fixtures.
    """
    env_vars = {
        "LDAP_URL": os.environ.get("LDAP_URL", "ldap://localhost:33891"),
        "LDAP_BASE_DN": os.environ.get("LDAP_BASE_DN", "dc=test,dc=com"),
        "LDAP_BIND_DN": os.environ.get("LDAP_BIND_DN", "cn=Directory Manager"),
        "LDAP_BIND_PASSWORD": os.environ.get("LDAP_BIND_PASSWORD", "TestPassword123"),
        # Enable exposed mode for existing tests (privacy tests override this)
        "LDAP_MCP_EXPOSE_SENSITIVE_DATA": "true",
    }

    with patch.dict(os.environ, env_vars):
        yield env_vars


@pytest.fixture
def server_config(mock_env) -> LDAPServerConfig:
    """Return the LDAP server configuration used by DirSrvMCP."""
    return LDAPServerConfig.from_env()


@pytest.fixture
def dirsrv_server(server_config) -> DirSrvMCP:
    """Create a DirSrvMCP instance backed by the configured 389 DS instance.

    Note: Per FastMCP testing guidelines, we do NOT open clients in fixtures
    as this can create hard-to-diagnose issues with event loops.
    """
    return DirSrvMCP(
        servers=[server_config],
        include_env_fallback=False,
    )


@pytest.fixture
def multiserver_config(mock_env, integration_inventory):
    """Load multi-server configuration from tests-servers.json or environment.

    Returns None if no multi-server config is available.
    Depends on mock_env to ensure LDAP_MCP_EXPOSE_SENSITIVE_DATA is set.
    """
    config_path = integration_inventory
    if config_path and os.path.exists(config_path):
        return load_config(config_file=config_path)
    return None


@pytest.fixture
def dirsrv_multiserver(multiserver_config) -> DirSrvMCP:
    """Create a DirSrvMCP instance with multiple servers configured.

    Skips tests if multi-server config is not available.
    """
    if multiserver_config is None:
        pytest.skip("Multi-server config not available (set LDAP_SERVERS_CONFIG)")

    return DirSrvMCP(
        servers=multiserver_config.servers,
        include_env_fallback=False,
    )


@pytest.fixture
def test_server_names() -> list[str]:
    """Expected test server names."""
    return ["ds-test-1", "ds-test-2", "ds-test-3"]


@pytest.fixture
def expected_test_users() -> list[str]:
    """Expected test users for verification."""
    return [
        "testuser1",
        "testuser2",
        "lockeduser",
        "contractor",
    ]


@pytest.fixture
def expected_test_groups() -> list[str]:
    """Expected test groups for verification."""
    return [
        "testgroup1",
        "testgroup2",
    ]


@pytest.fixture
def anonymous_server_config(mock_env) -> LDAPServerConfig:
    """Create a server config for anonymous access testing."""
    return LDAPServerConfig(
        name="anon-test",
        hostname="localhost",
        port=int(os.environ.get("LDAP_URL", "ldap://localhost:33891").split(":")[-1]),
        base_dn=os.environ.get("LDAP_BASE_DN", "dc=test,dc=com"),
        auth_method=LDAPAuthMethod.ANONYMOUS,
    )


@pytest.fixture
def dirsrv_anonymous_server(anonymous_server_config) -> DirSrvMCP:
    """Create a DirSrvMCP instance configured for anonymous access."""
    return DirSrvMCP(
        servers=[anonymous_server_config],
        include_env_fallback=False,
    )

