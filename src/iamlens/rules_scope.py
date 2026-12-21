"""Rules about grants that are broader than any workload needs."""

from __future__ import annotations

from ._common import PUBLIC_GUARD_KEYS, action_is_write, condition_keys, is_public, sample
from .findings import Finding, Severity
from .statements import Statement


def check_full_admin(statement: Statement) -> list[Finding]:
    if not statement.allows or statement.has_condition():
        return []
    if "*" not in statement.actions or "*" not in statement.resources:
        return []
    return [
        Finding(
            rule="allow-full-admin",
            severity=Severity.HIGH,
            index=statement.index,
            where="Action/Resource",
            message="Allow on Action * and Resource * with no condition",
            advice=(
                "This is administrator access. Name the actions and ARNs it needs, or "
                "keep it behind a permissions boundary."
            ),
        )
    ]


def check_public_principal(statement: Statement) -> list[Finding]:
    if not statement.allows or not is_public(statement):
        return []
    if condition_keys(statement) & PUBLIC_GUARD_KEYS:
        return []
    return [
        Finding(
            rule="public-principal",
            severity=Severity.HIGH,
            index=statement.index,
            where="Principal",
            message='Principal "*" allows anyone, and no account guard condition is set',
            advice=(
                "Replace the wildcard with concrete account or role ARNs, or add an "
                "aws:SourceAccount / aws:SourceArn / aws:PrincipalOrgID condition."
            ),
        )
    ]


def check_pass_role(statement: Statement) -> list[Finding]:
    if not statement.allows or "*" not in statement.resources:
        return []
    if not any(action.lower() == "iam:passrole" for action in statement.actions):
        return []
    return [
        Finding(
            rule="pass-role-unscoped",
            severity=Severity.HIGH,
            index=statement.index,
            where="Resource",
            message="iam:PassRole is allowed on Resource *",
            advice=(
                "PassRole is privilege escalation: a caller can hand any role to a "
                "service it controls. Name the role ARNs and add iam:PassedToService."
            ),
        )
    ]


def check_action_wildcard(statement: Statement) -> list[Finding]:
    if not statement.allows:
        return []
    partial = [a for a in statement.actions if "*" in a and a != "*"]
    if not partial:
        return []
    write_like = [a for a in partial if action_is_write(a)]
    return [
        Finding(
            rule="action-wildcard",
            severity=Severity.MEDIUM if write_like else Severity.LOW,
            index=statement.index,
            where="Action",
            message=f"Wildcard actions grant actions the author did not list ({sample(partial)})",
            advice=(
                "Wildcards grow silently as a service adds actions. List the actions, or "
                "confirm the service has no write actions you would not grant."
            ),
        )
    ]


def check_resource_wildcard_write(statement: Statement) -> list[Finding]:
    if not statement.allows or statement.has_condition():
        return []
    if "*" not in statement.resources or "*" in statement.actions:
        return []  # the second case is allow-full-admin
    # A wildcard action on Resource * is already one finding (action-wildcard);
    # repeating it as a resource problem would just double the noise.
    if any("*" in action for action in statement.actions):
        return []
    write_actions = [
        action
        for action in statement.actions
        if action_is_write(action) and action.lower() != "iam:passrole"
    ]
    if not write_actions:
        return []  # PassRole on * has its own rule
    return [
        Finding(
            rule="write-on-all-resources",
            severity=Severity.MEDIUM,
            index=statement.index,
            where="Resource",
            message=(
                "Write-capable actions are allowed on every resource "
                f"({sample(write_actions)})"
            ),
            advice="Scope Resource to the buckets, tables or functions the workload owns.",
        )
    ]
