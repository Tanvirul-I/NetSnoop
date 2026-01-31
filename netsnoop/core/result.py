from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


@dataclass
class Result:
    status: str
    target: str
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    latency_ms: Optional[float] = None
    details: Dict[str, Any] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "target": self.target,
            "timestamp": self.timestamp.isoformat(),
            "latency_ms": self.latency_ms,
            "details": self.details,
            "errors": self.errors,
        }

    def add_error(self, message: str) -> None:
        self.status = "error"
        self.errors.append(message)
