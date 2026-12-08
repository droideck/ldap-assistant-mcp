# OpenLDAP Tools Reference

Complete reference for OpenLDAP MCP tools, resources, and prompts.

This documentation covers the `openldap_mcp` provider.

> **Status:** In Development
>
> OpenLDAP support is currently under development. This document will be updated as tools are implemented.

The OpenLDAP provider is an early experimental stub and does not yet include the privacy sanitizer or middleware that the 389 DS provider has.

## Implemented Tools

The following tools are available today (registered in `src/ldap_assistant_mcp/openldap_mcp/server.py`):

- `describe_connection()` - Shows the stored connection settings for a server without contacting it
- `whoami()` - Binds to the server and returns the authenticated identity (simple and SASL EXTERNAL auth only)

## Planned Tools

The following tools are planned for the OpenLDAP provider:

### Health & Diagnostics
- `first_look()` - Quick health overview
- `monitor_stats()` - OpenLDAP monitor backend statistics

### User Management
- `list_all_users()` - Enumerate users
- `search_users_by_name()` - Search by name/email
- `get_user_details()` - Get user details

### Group Management
- `list_all_groups()` - Enumerate groups

### Advanced
- `ldap_search()` - Generic LDAP search

## Configuration

Configure the experimental provider through its single-server environment settings.
For example, to connect anonymously to a local test directory, run

```sh
export LDAP_PROVIDER=openldap
export LDAP_MCP_EXPERIMENTAL_OPENLDAP=true
export LDAP_URL=ldap://localhost:389
export LDAP_AUTH_METHOD=anonymous
ldap-assistant-mcp
```

For an authenticated remote connection, set an `ldaps://` URL, `LDAP_AUTH_METHOD=simple`,
`LDAP_BIND_DN`, and `LDAP_BIND_PASSWORD_FILE`. Certificate verification is enabled by default.

## Contributing

Contributions to OpenLDAP support are welcome! See [CONTRIBUTING.md](../../docs/CONTRIBUTING.md) for guidelines.
