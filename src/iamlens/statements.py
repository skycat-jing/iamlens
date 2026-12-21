"""Normalise one IAM statement into plain Python values."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


def _as_list(value: Any) -> list[str]:
    """IAM allows a bare string wherever a list is allowed."""
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, str)]
    return []


def principal_values(principal: Any) -> list[str]:
    """Flatten Principal, which is a string, a list or a map of kinds."""
    if isinstance(principal, str):
        return [principal]
    if isinstance(principal, list):
        return [item for item in principal if isinstance(item, str)]
    if isinstance(principal, dict):
        values: list[str] = []
        for key in sorted(principal):
            values.extend(_as_list(principal[key]))
        return values
    return []


@dataclass(frozen=True)
class Statement:
    index: int
    effect: str
    actions: tuple[str, ...]
    not_actions: tuple[str, ...]
    resources: tuple[str, ...]
    not_resources: tuple[str, ...]
    principals: tuple[str, ...]
    condition: dict[str, Any] = field(default_factory=dict)
    sid: str | None = None

    @property
    def allows(self) -> bool:
        return self.effect == "Allow"

    @property
    def denies(self) -> bool:
        return self.effect == "Deny"

    def has_condition(self) -> bool:
        return bool(self.condition)

    def is_trust_policy_statement(self) -> bool:
        """A statement that hands a role to somebody is a trust statement."""
        return bool(self.principals) and any(
            action.lower().startswith(("sts:", "iam:")) for action in self.actions
        )


def parse_statement(raw: dict[str, Any], index: int) -> Statement:
    effect = str(raw.get("Effect", "")).strip()
    condition = raw.get("Condition")
    return Statement(
        index=index,
        effect=effect[:1].upper() + effect[1:].lower(),
        actions=tuple(_as_list(raw.get("Action"))),
        not_actions=tuple(_as_list(raw.get("NotAction"))),
        resources=tuple(_as_list(raw.get("Resource"))),
        not_resources=tuple(_as_list(raw.get("NotResource"))),
        principals=tuple(principal_values(raw.get("Principal"))),
        condition=condition if isinstance(condition, dict) else {},
        sid=raw.get("Sid") if isinstance(raw.get("Sid"), str) else None,
    )


def parse_policy(document: dict[str, Any]) -> list[Statement]:
    raw = document.get("Statement")
    if isinstance(raw, dict):
        raw = [raw]
    if not isinstance(raw, list):
        return []
    statements = []
    for position, item in enumerate(raw):
        if isinstance(item, dict):
            statements.append(parse_statement(item, position))
    return statements
