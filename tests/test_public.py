"""Public contract tests for view privilege resolution."""

from __future__ import annotations

import pytest

from sqlview import can_select_view, expand_roles, has_privilege


def grant(grantee, privilege, obj, columns=None, grant_option=False):
    return {
        "grantee": grantee,
        "privilege": privilege,
        "object": obj,
        "columns": columns,
        "grant_option": grant_option,
    }


def view(security="definer", definer="alice", sources=None):
    return {
        "name": "report.v",
        "definer": definer,
        "security": security,
        "columns": ["id", "amount"],
        "sources": sources
        or [{"object": "sales.orders", "columns": ["id", "amount"]}],
    }


def test_role_membership_is_transitive() -> None:
    roles = {"alice": ["dev"], "dev": ["ops"]}
    grants = [grant("ops", "select", "sales.orders")]
    assert expand_roles(roles, "alice") == {"dev", "ops"}
    assert has_privilege(grants, roles, "alice", "select", "sales.orders") is True


def test_role_cycles_are_rejected() -> None:
    roles = {"alice": ["a"], "a": ["b"], "b": ["a"]}
    with pytest.raises(ValueError):
        expand_roles(roles, "alice")


def test_public_grants_apply_to_everyone() -> None:
    grants = [grant("public", "select", "sales.orders")]
    assert has_privilege(grants, {}, "bob", "select", "sales.orders") is True


def test_table_grant_covers_a_column_query() -> None:
    grants = [grant("alice", "select", "sales.orders")]
    assert has_privilege(grants, {}, "alice", "select", "sales.orders", "amount") is True


def test_direct_grants_are_used_without_roles() -> None:
    grants = [grant("alice", "select", "sales.orders")]
    assert has_privilege(grants, {}, "alice", "select", "sales.orders") is True
    assert has_privilege(grants, {}, "bob", "select", "sales.orders") is False