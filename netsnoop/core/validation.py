"""Validation utilities for netsnoop."""

from __future__ import annotations


def validate_timeout(value: float, param_name: str = "timeout") -> None:
    """Validate that a timeout value is positive.

    Args:
        value: The timeout value to validate.
        param_name: Name of the parameter for error messages.

    Raises:
        ValueError: If the timeout is not greater than 0.
    """
    if value <= 0:
        raise ValueError(f"{param_name} must be greater than 0, got {value}")
