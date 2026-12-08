"""Shared DSE/LDIF helpers for offline and archive tools.

Centralises DN handling (using ``ldap.dn`` for proper parsing) and the
low-level ``DSEldif._contents`` helpers that were previously duplicated
across config.py, indexes.py, health.py, and archive.py.
"""

from __future__ import annotations

import base64
import binascii
import os
from typing import Dict, List

import ldap.dn
from lib389.dseldif import DSEldif

from ldap_assistant_mcp.lib.privacy import is_secret_attribute


def dse_security_enabled(dse: DSEldif) -> bool | None:
    """Read the TLS switch, preserving unknown for missing or invalid evidence."""
    value = dse.get("cn=config", "nsslapd-security", single=True)
    return {"on": True, "off": False}.get((value or "").lower())


def _decode_base64_value(b64_text: str) -> str:
    """Decode a base64 LDIF value (``attr:: ...``) to text.

    Returns the raw base64 string unchanged if it does not decode —
    better a recognisable base64 blob than a crash.
    """
    try:
        return base64.b64decode(b64_text, validate=True).decode(
            "utf-8", errors="replace"
        )
    except (binascii.Error, ValueError):
        return b64_text


def _parse_ldif_value(line: str) -> str:
    """Extract the value from an LDIF attribute line.

    Handles ``attr: value\\n``, ``attr:: base64\\n`` (decoded to text),
    and ``attr:\\n`` (empty).
    """
    colon_pos = line.index(":")
    rest = line[colon_pos + 1:].rstrip("\n")
    if rest.startswith(": "):
        return _decode_base64_value(rest[2:].strip())
    if rest.startswith(":"):
        return _decode_base64_value(rest[1:].strip())
    return rest.lstrip(" ")


# lib389 DSEldif._find_attr assumes "attr: value\n" format and crashes with
# IndexError on empty values ("attr:\n").  It also matches attribute names
# case-sensitively, while LDAP attributes are case-insensitive and real
# dse.ldif files use camelCase (e.g. nsDS5ReplicaRoot, nsDS5Flags).
# Patch it to use proper LDIF parsing with case-insensitive attr matching.
#
# Signature compatibility: lib389 >= 3.3 added a ``lower`` kwarg (opt-in
# case-insensitive matching) that ``DSEldif.get()`` always passes through.
# Accept it for both old and new lib389, and ignore it — this replacement
# is always case-insensitive, a superset of ``lower=True``.
def _find_attr(self, entry_dn, attr, lower=False):
    entry_dn_i = self._contents.index("dn: {}\n".format(entry_dn.lower()))
    attr_data = {}

    try:
        dn_end_i = self._contents[entry_dn_i:].index("\n")
    except ValueError:
        dn_end_i = len(self._contents)

    entry_slice = self._contents[entry_dn_i:entry_dn_i + dn_end_i]
    attr_lower = attr.lower()

    for line_i, line in enumerate(entry_slice):
        colon_pos = line.find(":")
        if colon_pos <= 0:
            continue
        if line[:colon_pos].lower() == attr_lower:
            attr_data[line_i] = _parse_ldif_value(line)

    if not attr_data:
        raise ValueError(
            "Attribute {} wasn't found under dn: {}".format(attr, entry_dn.lower())
        )

    return entry_dn_i, attr_data


DSEldif._find_attr = _find_attr


# lib389 DSEldif.__init__ unwraps LDIF continuation lines with a loop that
# only appends the buffered line once the NEXT line starts — the file's
# final line is silently dropped.  A dse.ldif without a trailing blank line
# therefore loses the last attribute of its last entry.  Wrap __init__ and
# rebuild _contents with the same unwrap rules, keeping the trailing line.
if not getattr(DSEldif.__init__, "_ldap_assistant_mcp_patched", False):
    _orig_dseldif_init = DSEldif.__init__

    def _dseldif_init(self, instance, serverid=None, path=None):
        _orig_dseldif_init(self, instance, serverid=serverid, path=path)
        contents = []
        processed = ""
        with open(self.path, "r") as fh:
            for line in fh:
                if not line.startswith(" "):
                    if processed:
                        contents.append(processed)
                    processed = line.lower() if line.startswith("dn:") else line
                else:
                    processed = processed[:-1] + line[1:]
        if processed:
            contents.append(processed)
        self._contents = contents

    _dseldif_init._ldap_assistant_mcp_patched = True
    DSEldif.__init__ = _dseldif_init


def normalize_dn(dn_str: str) -> str:
    """Normalize a DN for case-insensitive comparison using ``ldap.dn``."""
    try:
        parsed = ldap.dn.str2dn(dn_str)
        normalized = [
            [(a.lower(), v.lower(), t) for a, v, t in rdn]
            for rdn in parsed
        ]
        return ldap.dn.dn2str(normalized)
    except Exception:
        return dn_str.lower()


def dn_equals(dn1: str, dn2: str) -> bool:
    """Case-insensitive DN equality check."""
    return normalize_dn(dn1) == normalize_dn(dn2)


def is_direct_child_of(child_dn: str, parent_dn: str) -> bool:
    """Check if *child_dn* is a direct (depth-1) child of *parent_dn*."""
    try:
        child_parsed = ldap.dn.str2dn(child_dn)
        parent_parsed = ldap.dn.str2dn(parent_dn)
        if len(child_parsed) != len(parent_parsed) + 1:
            return False
        for c_rdn, p_rdn in zip(child_parsed[1:], parent_parsed):
            if [(a.lower(), v.lower(), t) for a, v, t in c_rdn] != \
               [(a.lower(), v.lower(), t) for a, v, t in p_rdn]:
                return False
        return True
    except Exception:
        return False


def is_under_dn(dn: str, parent_dn: str) -> bool:
    """Check if *dn* is anywhere under *parent_dn* (any depth)."""
    try:
        dn_parsed = ldap.dn.str2dn(dn)
        parent_parsed = ldap.dn.str2dn(parent_dn)
        if len(dn_parsed) <= len(parent_parsed):
            return False
        tail = dn_parsed[-len(parent_parsed):]
        for c_rdn, p_rdn in zip(tail, parent_parsed):
            if [(a.lower(), v.lower(), t) for a, v, t in c_rdn] != \
               [(a.lower(), v.lower(), t) for a, v, t in p_rdn]:
                return False
        return True
    except Exception:
        return False


def get_rdn_value(dn: str) -> tuple:
    """Return ``(attr, value)`` of the leftmost RDN, lowercased.

    Returns ``("", "")`` on parse failure.
    """
    try:
        parsed = ldap.dn.str2dn(dn)
        if parsed:
            attr, val, _ = parsed[0][0]
            return attr.lower(), val.lower()
    except Exception:
        pass
    return "", ""


def get_dse_ldif_path(ds) -> str:
    """Get path to dse.ldif from DirSrv or ArchiveDirSrv."""
    if hasattr(ds, "dse_ldif_path") and ds.dse_ldif_path:
        return ds.dse_ldif_path
    config_dir = getattr(ds.ds_paths, "config_dir", None)
    if not config_dir:
        raise FileNotFoundError(
            "No dse.ldif available: this archive provides logs only "
            "(no config directory). Configure archive_path or config_path "
            "pointing at the instance configuration to use config tools."
        )
    return os.path.join(config_dir, "dse.ldif")


def find_child_dns(dse, parent_dn: str) -> List[str]:
    """Find direct child entry DNs under *parent_dn* from ``DSEldif._contents``."""
    children = []
    for line in dse._contents:
        if not line.startswith("dn: "):
            continue
        dn = line[4:].rstrip("\n")
        if is_direct_child_of(dn, parent_dn):
            children.append(dn)
    return children


def get_all_entry_attrs(dse, entry_dn: str) -> Dict[str, List[str]]:
    """Get non-credential attributes of an entry from ``DSEldif._contents``.

    Returns ``{attr_name: [values]}`` where values are strings.
    Uses :func:`normalize_dn` for matching so that case differences in the
    DN do not prevent a hit.
    """
    target_norm = normalize_dn(entry_dn)
    start_idx = None
    for idx, line in enumerate(dse._contents):
        if line.startswith("dn: "):
            dn = line[4:].rstrip("\n")
            if normalize_dn(dn) == target_norm:
                start_idx = idx
                break

    if start_idx is None:
        return {}

    attrs: Dict[str, List[str]] = {}
    for i in range(start_idx + 1, len(dse._contents)):
        line = dse._contents[i]
        if line == "\n" or line.startswith("dn: "):
            break
        colon_idx = line.find(":")
        if colon_idx <= 0:
            continue
        attr_name = line[:colon_idx]
        if is_secret_attribute(attr_name):
            continue
        value = _parse_ldif_value(line)
        attrs.setdefault(attr_name, []).append(value)
    return attrs
