"""Minimal Result type for explicit error handling.

Mirrors apps/worker/src/types/result.ts

A discriminated union that makes error handling explicit without adding
heavy machinery. Used in key modules where callers need to make decisions
based on error type.
"""

from dataclasses import dataclass
from typing import Generic, TypeVar

T = TypeVar("T")
E = TypeVar("E")


@dataclass
class Ok(Generic[T]):
    ok: bool = True
    value: T | None = None


@dataclass
class Err(Generic[E]):
    ok: bool = False
    error: E | None = None


Result = Ok[T] | Err[E]


def ok(value: T) -> Ok[T]:
    """Create a success Result."""
    return Ok(ok=True, value=value)


def err(error: E) -> Err[E]:
    """Create an error Result."""
    return Err(ok=False, error=error)


def is_ok(result: Result[T, E]) -> bool:
    """Type guard for Ok variant."""
    return result.ok is True


def is_err(result: Result[T, E]) -> bool:
    """Type guard for Err variant."""
    return result.ok is False
