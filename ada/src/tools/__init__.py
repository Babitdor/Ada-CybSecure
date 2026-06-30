"""Tool integration framework for Shannon.

Mirrors apps/worker/src/tools/

Provides a registry of security tools with availability checking,
categorised access, and output-parsing wrappers that convert raw
tool output into Shannon's graph types.

Also exposes the :class:`DecisionEngine` for target-aware tool
selection and parameter optimisation (extracted from HexStrike AI).
"""

from .decision_engine import DecisionEngine, TargetProfile, TargetType, TechnologyStack
from .error_recovery import ErrorRecovery, ErrorType, RecoveryAction, RecoveryStrategy
from .tool_registry import ToolRegistry, SecurityTool, ToolCommand

__all__ = [
    "ToolRegistry",
    "SecurityTool",
    "ToolCommand",
    "DecisionEngine",
    "TargetProfile",
    "TargetType",
    "TechnologyStack",
    "ErrorRecovery",
    "ErrorType",
    "RecoveryAction",
    "RecoveryStrategy",
]
