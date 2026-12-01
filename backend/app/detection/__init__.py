"""Detection engine: rule loading, per-IP runner, and alert construction."""

from .alert_engine import Alert, build_alert
from .rule_loader import (
    CompiledRule,
    RuleValidationError,
    compile_rule,
    load_rules_from_file,
)
from .runner import PerIPDetector

__all__ = [
    "Alert",
    "build_alert",
    "CompiledRule",
    "RuleValidationError",
    "compile_rule",
    "load_rules_from_file",
    "PerIPDetector",
]
