from dataclasses import dataclass
from typing import Optional


def _bool_option(prefer_ipv6: bool, prefer_ipv4: bool) -> Optional[int]:
    if prefer_ipv6 and prefer_ipv4:
        return None
    if prefer_ipv6:
        return 6
    if prefer_ipv4:
        return 4
    return None


@dataclass
class GlobalConfig:
    timeout: float = 3.0
    retries: int = 0
    prefer_ipv6: bool = False
    prefer_ipv4: bool = False
    json_output: bool = False
    verbose: bool = False
    quiet: bool = False

    def family_hint(self) -> Optional[int]:
        return _bool_option(self.prefer_ipv6, self.prefer_ipv4)


@dataclass
class CommandConfig:
    timeout: float
    count: int
    interval: float
    resolve: bool
    json_output: bool
    family: Optional[int]
