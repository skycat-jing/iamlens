"""Rules about trust policies and about fields that do nothing where they sit."""

from __future__ import annotations

from ._common import condition_keys, is_public
from .findings import Finding, Severity
from .statements import Statement

TRUST_GUARD_KEYS = frozenset({"aws:principalorgid", "aws:sourceaccount", "aws:sourcearn"})


def check_trust_without_external_id(statement: Statement) -> list[Finding]:
    if not statement.allows or not statement.is_trust_policy_statement():
        return []
    if is_public(statement):
        return []  # reported by public-principal, and not fixable with ExternalId
    keys = condition_keys(statement)
    if "sts:externalid" in keys or keys & TRUST_GUARD_KEYS:
        return []
    return [
        Finding(
            rule="trust-without-external-id",
            severity=Severity.MEDIUM,
            index=statement.index,
            where="Condition",
            message="A third-party principal can assume this role with no sts:ExternalId",
            advice=(
                "When another account or vendor assumes the role, require sts:ExternalId "
                "so a confused-deputy request cannot borrow your trust."
            ),
        )
    ]


def check_principal_in_identity_policy(statement: Statement) -> list[Finding]:
    if not statement.principals or statement.is_trust_policy_statement():
        return []
    return [
        Finding(
            rule="principal-in-identity-policy",
            severity=Severity.LOW,
            index=statement.index,
            where="Principal",
            message="Principal is ignored in identity-based policies",
            advice=(
                "Only resource policies and trust policies read Principal. If this file "
                "is attached to a user, group or role, the field does nothing."
            ),
        )
    ]


def check_deny_not_action(statement: Statement) -> list[Finding]:
    if not statement.denies or not statement.not_actions:
        return []
    return [
        Finding(
            rule="deny-not-action",
            severity=Severity.LOW,
            index=statement.index,
            where="NotAction",
            message="Deny is written as NotAction, so it covers everything not listed",
            advice=(
                "This is correct for a guardrail such as an SCP, but it also denies "
                "actions added after the policy was written. Confirm that is intended."
            ),
        )
    ]


def check_empty_condition(statement: Statement) -> list[Finding]:
    empty = [
        operator
        for operator, block in statement.condition.items()
        if isinstance(block, dict) and not block
    ]
    if not empty:
        return []
    return [
        Finding(
            rule="empty-condition",
            severity=Severity.MEDIUM,
            index=statement.index,
            where="Condition",
            message=f"Condition operator {empty[0]} has no keys, so it narrows nothing",
            advice=(
                "A condition block that is present but empty reads like a guard and is "
                "not one. Remove it or fill in the key and value."
            ),
        )
    ]
