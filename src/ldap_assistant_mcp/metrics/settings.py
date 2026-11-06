"""Resolve metrics settings without exposing configuration values in errors."""

import os

DEFAULT_MAX_BYTES = 50 * 1024 * 1024


def metrics_settings(overrides=None):
    overrides = overrides or {}
    values = {key: overrides[key] if key in overrides else os.environ.get(env, default)
              for key, env, default in (
                  ('metrics_enabled', 'LDAP_MCP_METRICS_ENABLED', False),
                  ('metrics_file', 'LDAP_MCP_METRICS_FILE', None),
                  ('metrics_max_bytes', 'LDAP_MCP_METRICS_MAX_BYTES', DEFAULT_MAX_BYTES))}
    enabled = values['metrics_enabled']
    if isinstance(enabled, bool):
        pass
    elif str(enabled).strip().lower() in {'1', 'true', 'yes', 'on', '0', 'false', 'no', 'off'}:
        enabled = str(enabled).strip().lower() in {'1', 'true', 'yes', 'on'}
    else:
        raise ValueError('metrics_enabled must be a boolean')
    size = values['metrics_max_bytes']
    if isinstance(size, bool) or not isinstance(size, (str, int)) or not str(size).isdigit() or int(size) <= 0:
        raise ValueError('metrics_max_bytes must be a positive integer')
    path = values['metrics_file']
    if path is not None and (not isinstance(path, str) or '\x00' in path):
        raise ValueError('metrics_file must be a file path')
    if enabled and (not path or not path.strip()):
        raise ValueError('metrics_file is required when metrics_enabled is true')
    return {'metrics_enabled': enabled, 'metrics_file': path, 'metrics_max_bytes': int(size)}
