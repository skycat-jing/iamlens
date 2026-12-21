"""Helpers shared by the rule modules."""

from __future__ import annotations

from .statements import Statement

# Actions that change data or access rather than read it. Used only to tell
# "read-only wildcard" apart from "wildcard that can also delete things".
WRITE_VERBS = (
    "put",
    "create",
    "delete",
    "update",
    "modify",
    "attach",
    "detach",
    "set",
    "run",
    "terminate",
    "add",
    "remove",
    "invoke",
    "pass",
    "assume",
    "write",
    "restore",
    "start",
    "stop",
    "tag",
    "publish",
    "send",
)

# Conditions that legitimately narrow a public principal to one account.
PUBLIC_GUARD_KEYS = frozenset(
    {
        "aws:sourceaccount",
        "aws:sourcearn",
        "aws:principalorgid",
        "aws:principalaccount",
        "aws:userid",
    }
)


def is_public(statement: Statement) -> bool:
    return any(value.strip() == "*" for value in statement.principals)


def condition_keys(statement: Statement) -> set[str]:
    keys: set[str] = set()
    for block in statement.condition.values():
        if isinstance(block, dict):
            keys.update(key.lower() for key in block)
    return keys


def action_is_write(action: str) -> bool:
    verb_part = action.split(":", 1)[-1].strip().lower()
    if not verb_part or verb_part == "*":
        # "s3:*" grants every action in the service, writes included.
        return True
    return any(verb in verb_part for verb in WRITE_VERBS)


def sample(items: list[str], limit: int = 3) -> str:
    return ", ".join(sorted(items)[:limit])
