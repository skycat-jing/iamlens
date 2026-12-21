"""The rule set, in the order findings are collected."""

from __future__ import annotations

from .findings import Finding
from .rules_scope import (
    check_action_wildcard,
    check_full_admin,
    check_pass_role,
    check_public_principal,
    check_resource_wildcard_write,
)
from .rules_trust import (
    check_deny_not_action,
    check_empty_condition,
    check_principal_in_identity_policy,
    check_trust_without_external_id,
)
from .statements import Statement

RULES = (
    check_full_admin,
    check_public_principal,
    check_pass_role,
    check_action_wildcard,
    check_resource_wildcard_write,
    check_trust_without_external_id,
    check_empty_condition,
    check_deny_not_action,
    check_principal_in_identity_policy,
)


def run_rules(statements: list[Statement]) -> list[Finding]:
    findings: list[Finding] = []
    for statement in statements:
        for rule in RULES:
            findings.extend(rule(statement))
    return findings
