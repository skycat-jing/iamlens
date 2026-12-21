"""Load an IAM policy document from disk.

The file may be a bare policy document, or a wrapper as produced by
``aws iam get-policy-version`` where the document sits under
``PolicyVersion.Document`` (sometimes URL-encoded).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import unquote


class PolicyError(ValueError):
    """The file is not a policy document we can read."""


def _decode_document(value: Any) -> dict[str, Any]:
    if isinstance(value, str):
        try:
            value = json.loads(unquote(value))
        except json.JSONDecodeError as exc:
            raise PolicyError(f"policy document string is not JSON: {exc.msg}") from exc
    if not isinstance(value, dict):
        raise PolicyError("policy document is not a JSON object")
    return value


def load_document(path: Path) -> dict[str, Any]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyError(f"cannot read {path}: {exc.strerror or exc}") from exc
    try:
        raw = json.loads(text)
    except json.JSONDecodeError as exc:
        raise PolicyError(f"{path} is not valid JSON at line {exc.lineno}: {exc.msg}") from exc
    if not isinstance(raw, dict):
        raise PolicyError(f"{path} does not contain a JSON object")

    if "Statement" in raw:
        return raw

    version = raw.get("PolicyVersion")
    if isinstance(version, dict) and "Document" in version:
        return _decode_document(version["Document"])

    # Some tooling emits {"document": ...} or the document as a string.
    for key in ("document", "Document", "policy"):
        if key in raw:
            return _decode_document(raw[key])

    raise PolicyError(f"{path} has no Statement and no embedded policy document")


def guess_kind(document: dict[str, Any]) -> str:
    """Tell a trust policy from an identity policy by its statements."""
    raw = document.get("Statement")
    items = raw if isinstance(raw, list) else [raw]
    for item in items:
        if isinstance(item, dict) and "Principal" in item:
            return "resource"
    return "identity"
