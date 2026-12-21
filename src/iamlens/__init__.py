"""iamlens: static checks for over-broad AWS IAM policy grants."""

from .findings import Finding, Severity
from .rules import run_rules
from .statements import Statement, parse_policy

__all__ = ["Finding", "Severity", "Statement", "parse_policy", "run_rules"]
__version__ = "0.1.0"
