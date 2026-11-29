"""View privilege resolution with definer and invoker security.

A reporting schema exposes views over privileged tables.  The resolver expands
role membership transitively, treats PUBLIC as everybody, honours column level
grants, and switches between the definer and the caller according to the
security mode of the view.
"""

from __future__ import annotations

VALID_SECURITY = ("definer", "invoker")
PUBLIC = "public"


def _require_str(value, what):
    """Return ``value`` unchanged, or raise when it is not a non-empty string."""
    if not isinstance(value, str) or not value:
        raise ValueError("%s must be a non-empty string" % what)
    return value


def normalize_grant(entry):
    """Return a grant with lower-cased names and canonical columns."""
    if not isinstance(entry, dict):
        raise ValueError("grant must be a mapping")
    for key in ("grantee", "privilege", "object"):
        if key not in entry:
            raise ValueError("grant is missing %s" % key)
        _require_str(entry[key], "grant field %s" % key)
    columns = entry.get("columns")
    if columns is not None:
        if not isinstance(columns, (list, tuple)) or not columns:
            raise ValueError("columns must be a non-empty sequence")
        for column in columns:
            _require_str(column, "column name")
        columns = sorted({column.lower() for column in columns})
    return {
        "grantee": entry["grantee"].lower(),
        "privilege": entry["privilege"].lower(),
        "object": entry["object"].lower(),
        "columns": columns,
        "grant_option": bool(entry.get("grant_option", False)),
    }


def _role_index(roles):
    """Return a case-insensitive ``role -> members`` index.

    Role names compare case-insensitively, so ``Dev`` and ``dev`` are the same
    role.  Keys differing only in case are merged rather than rejected, which
    keeps the result independent of how the configuration spells each name.
    """
    if not isinstance(roles, dict):
        raise ValueError("roles must be a mapping")
    index = {}
    for role, members in roles.items():
        _require_str(role, "role name")
        if isinstance(members, str) or not isinstance(
            members, (list, tuple, set, frozenset)
        ):
            raise ValueError("role membership must be a sequence of role names")
        normalized = index.setdefault(role.lower(), [])
        for member in members:
            _require_str(member, "role name")
            normalized.append(member.lower())
    return index


def expand_roles(roles, principal):
    """Return the transitive role closure of ``principal``.

    The closure excludes ``principal`` itself and always expands to its full
    depth: a role inherited two or more levels up grants the same privileges as
    a directly granted role.  Role names compare case-insensitively.  A cycle
    in the role graph is a configuration error and raises ``ValueError``.
    """
    index = _role_index(roles)
    _require_str(principal, "principal")
    base = principal.lower()
    resolved = set()
    # Roles currently on the DFS stack, used to detect back edges (cycles).
    on_path = set()

    def visit(role):
        if role in on_path:
            raise ValueError("role cycle detected at %s" % role)
        if role in resolved:
            return
        on_path.add(role)
        for parent in index.get(role, ()):
            visit(parent)
        on_path.remove(role)
        resolved.add(role)

    for role in index.get(base, ()):
        visit(role)
    return resolved


def _grantees(roles, principal):
    """Return every identity whose grants apply to ``principal``."""
    _require_str(principal, "principal")
    return {principal.lower(), PUBLIC} | expand_roles(roles, principal)


def has_privilege(grants, roles, principal, privilege, obj, column=None, grant_option=False):
    """Return True when ``principal`` holds ``privilege`` on ``obj``.

    A grant to ``PUBLIC`` applies to everybody, and the principal's transitive
    role closure counts alongside its direct grants.  Object, privilege, role
    and column names compare case-insensitively.  A table level grant covers
    every column; a column level grant covers only the columns it lists.  When
    ``grant_option`` is true only a grant that itself carries the grant option
    satisfies the request.
    """
    if not isinstance(grants, (list, tuple)):
        raise ValueError("grants must be a sequence")
    _require_str(principal, "principal")
    _require_str(privilege, "privilege")
    _require_str(obj, "object")
    privilege = privilege.lower()
    obj = obj.lower()
    if column is not None:
        _require_str(column, "column")
        column = column.lower()
    grantees = _grantees(roles, principal)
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
            # A table level request is satisfied only by a table level grant.
            if grant["columns"] is None:
                return True
            continue
        # A table level grant covers any column; a column grant must list it.
        if grant["columns"] is None or column in grant["columns"]:
            return True
    return False


def view_sources(view):
    """Return the normalized sources a view reads from."""
    if not isinstance(view, dict) or not isinstance(view.get("sources"), list):
        raise ValueError("view must declare its sources")
    sources = []
    for source in view["sources"]:
        if not isinstance(source, dict):
            raise ValueError("view source must be a mapping")
        obj = source.get("object")
        columns = source.get("columns")
        if not isinstance(obj, str) or not obj:
            raise ValueError("source object must be a non-empty string")
        if not isinstance(columns, (list, tuple)) or not columns:
            raise ValueError("source columns must be a non-empty sequence")
        normalized = []
        for column in columns:
            _require_str(column, "source column")
            normalized.append(column.lower())
        sources.append({"object": obj.lower(), "columns": normalized})
    return sources


def _view_context(view):
    """Validate the view header and return (name, security, definer)."""
    if not isinstance(view, dict):
        raise ValueError("view must be a mapping")
    name = view.get("name")
    _require_str(name, "view name")
    security = view.get("security", "definer")
    if not isinstance(security, str) or security.lower() not in VALID_SECURITY:
        raise ValueError("unknown view security mode")
    security = security.lower()
    definer = view.get("definer")
    if security == "definer":
        # The definer's identity is what the source checks run as.
        _require_str(definer, "view definer")
        definer = definer.lower()
    elif definer is not None and not isinstance(definer, str):
        raise ValueError("view definer must be a string")
    if isinstance(definer, str):
        definer = definer.lower()
    return name.lower(), security, definer


def can_select_view(view, user, grants, roles):
    """Return True when ``user`` may select from the view.

    Whatever the security mode, the caller must hold ``select`` on the view
    itself.  Under ``definer`` security the underlying sources are checked as
    the definer; under ``invoker`` security they are checked as the caller.
    """
    name, security, definer = _view_context(view)
    sources = view_sources(view)
    _require_str(user, "user")
    if security == "definer":
        effective = definer
    else:
        effective = user
    if not has_privilege(grants, roles, user, "select", name):
        return False
    for source in sources:
        for column in source["columns"]:
            if not has_privilege(
                grants, roles, effective, "select", source["object"], column
            ):
                return False
    return True


def visible_columns(view, user, grants, roles):
    """Return the view columns the caller may read.

    Visibility follows the same identity rules as :func:`can_select_view`.  A
    column is listed only when the effective identity actually holds a grant
    covering it; a caller without ``select`` on the view sees nothing.
    """
    name, security, definer = _view_context(view)
    if not isinstance(view.get("columns"), list):
        raise ValueError("view must declare its columns")
    view_columns = []
    for column in view["columns"]:
        _require_str(column, "view column")
        view_columns.append(column.lower())
    sources = view_sources(view)
    _require_str(user, "user")
    if security == "definer":
        effective = definer
    else:
        effective = user
    if not has_privilege(grants, roles, user, "select", name):
        return []
    visible = []
    seen = set()
    for column in view_columns:
        if column in seen:
            continue
        for source in sources:
            if column not in source["columns"]:
                continue
            if has_privilege(
                grants, roles, effective, "select", source["object"], column
            ):
                visible.append(column)
                seen.add(column)
                break
    return visible
