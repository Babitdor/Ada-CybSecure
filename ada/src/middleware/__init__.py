"""Middleware modules for Deep Agents integration.

Each middleware wraps a piece of the Shannon agent lifecycle:
- GitMiddleware: checkpoints + rollback
- AuditMiddleware: session logging + metrics
- ValidationMiddleware: output validation
- BillingMiddleware: spending cap detection
"""

from .git_middleware import GitMiddleware
from .audit_middleware import AuditMiddleware
from .validation_middleware import ValidationMiddleware
from .billing_middleware import BillingMiddleware

__all__ = [
    "GitMiddleware",
    "AuditMiddleware",
    "ValidationMiddleware",
    "BillingMiddleware",
]
