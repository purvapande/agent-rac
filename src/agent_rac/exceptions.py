"""Permission graph exceptions."""


class PermissionInvariantViolation(Exception):
    """Raised when a SPARQL invariant check fails."""


class GraphShapeViolationError(ValueError):
    """Raised when a graph write violates structural SHACL shape rules."""

    def __init__(self, message: str, violations: list | None = None) -> None:
        super().__init__(message)
        self.violations = list(violations or [])
