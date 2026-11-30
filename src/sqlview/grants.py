"""View privilege resolution with definer and invoker security.

A reporting schema exposes views over privileged tables.  The resolver expands
role membership transitively, treats PUBLIC as everybody, honours column level
grants, and switches between the definer and the caller according to the
security mode of the view.
"""

from __future__ import annotations

VALID_SECURITY = ("definer", "invoker")


def normalize_grant(entry):
    """Return a grant with lower-cased names and canonical columns."""
    if not isinstance(entry, dict):
        raise ValueError("grant must be a mapping")
    for key in ("grantee", "privilege", "object"):
        if key not in entry:
            raise ValueError("grant is missing %s" % key)
        value = entry[key]
        if not isinstance(value, str) or not value:
            raise ValueError("grant field %s must be a non-empty string" % key)
    columns = entry.get("columns")
    if columns is not None:
        if not isinstance(columns, (list, tuple)) or not columns:
            raise ValueError("columns must be a non-empty sequence")
        for column in columns:
            if not isinstance(column, str) or not column:
                raise ValueError("column names must be non-empty strings")
        columns = sorted({column.lower() for column in columns})
    return {
        "grantee": entry["grantee"].lower(),
        "privilege": entry["privilege"].lower(),
        "object": entry["object"].lower(),
        "columns": columns,
        "grant_option": bool(entry.get("grant_option", False)),
    }


def expand_roles(roles, principal):
    """Return the transitive role closure of ``principal``."""
    if not isinstance(roles, dict):
        raise ValueError("roles must be a mapping")
    resolved = set()

    def visit(role, path):
        if role in path:
            raise ValueError("role cycle")
        if role in resolved:
            return
        for parent in roles.get(role, ()):
            visit(parent, path | {role})
        resolved.add(role)

    for role in roles.get(principal, ()):
        visit(role, {principal})
    return resolved


def has_privilege(grants, roles, principal, privilege, obj, column=None, grant_option=False):
    """Return True when ``principal`` holds ``privilege`` on ``obj``."""
    if not isinstance(grants, (list, tuple)):
        raise ValueError("grants must be a sequence")
    if not isinstance(principal, str) or not principal:
        raise ValueError("principal must be a non-empty string")
    privilege = privilege.lower()
    obj = obj.lower()
    if column is not None:
        column = column.lower()
    grantees = {principal.lower()} | expand_roles(roles, principal) | {"public"}
    for entry in grants:
        grant = normalize_grant(entry)
        if grant["grantee"] not in grantees:
            continue
        if grant["privilege"] != privilege:
            continue
        if grant["object"] != obj:
            continue
        if grant_option and not grant["grant_option"]:
            continue
        if column is None:
            if grant["columns"] is None:
                return True
            continue
        if grant["columns"] is None or column in grant["columns"]:
            return True
    return False


def view_sources(view):
    """Return the normalized sources a view reads from."""
    if not isinstance(view, dict) or not isinstance(view.get("sources"), list):
        raise ValueError("view must declare its sources")
    sources = []
    for source in view["sources"]:
        obj = source.get("object")
        columns = source.get("columns")
        if not isinstance(obj, str) or not obj:
            raise ValueError("source object must be a non-empty string")
        if not isinstance(columns, (list, tuple)) or not columns:
            raise ValueError("source columns must be a non-empty sequence")
        sources.append(
            {
                "object": obj.lower(),
                "columns": [column.lower() for column in columns],
            }
        )
    return sources


def can_select_view(view, user, grants, roles):
    """Return True when ``user`` may select from the view."""
    if not isinstance(view, dict):
        raise ValueError("view must be a mapping")
    name = view.get("name")
    if not isinstance(name, str) or not name:
        raise ValueError("view must have a name")
    security = view.get("security", "definer").lower()
    if security not in VALID_SECURITY:
        raise ValueError("unknown view security mode")
    if not has_privilege(grants, roles, user, "select", name):
        return False
    effective = view["definer"] if security == "definer" else user
    for source in view_sources(view):
        for column in source["columns"]:
            if not has_privilege(grants, roles, effective, "select", source["object"], column):
                return False
    return True


def visible_columns(view, user, grants, roles):
    """Return the view columns the caller may read."""
    if not isinstance(view, dict) or not isinstance(view.get("columns"), list):
        raise ValueError("view must declare its columns")
    columns = []
    for column in view["columns"]:
        if has_privilege(grants, roles, user, "select", view["name"], column):
            columns.append(column)
    return columns
