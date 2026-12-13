"""
Data models for the ACF SDK.

Decision       — ALLOW | SANITISE | BLOCK enum returned by all hook calls.
SanitiseResult — returned on SANITISE decisions; contains the scrubbed payload.
ChunkResult    — returned by on_context; per-chunk decision and sanitised text.
MemoryWrite    — returned by memory_write; the value to store and its stamp.
FirewallError  — base exception for all ACF SDK errors.
"""
from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Optional


class Decision(enum.Enum):
    """The three possible enforcement outcomes."""
    ALLOW    = 0x00
    SANITISE = 0x01
    BLOCK    = 0x02

    @classmethod
    def from_byte(cls, b: int) -> "Decision":
        """Return the Decision corresponding to a response byte.

        Raises ValueError for any unrecognised byte.
        """
        for member in cls:
            if member.value == b:
                return member
        raise ValueError(f"Unknown decision byte: {b:#04x}")


@dataclass
class SanitiseResult:
    """Returned when the sidecar decides SANITISE.

    The caller should use ``sanitised_text`` in place of the original input.
    """
    decision: Decision                   # always Decision.SANITISE
    sanitised_payload: bytes             # raw bytes from the response frame
    sanitised_text: Optional[str] = None # UTF-8 decoded, or None if decoding fails


@dataclass
class ChunkResult:
    """Per-chunk result returned by ``Firewall.on_context``."""
    original: str
    decision: Decision
    sanitised_text: Optional[str] = None


@dataclass
class MemoryWrite:
    """Returned by ``Firewall.memory_write``.

    Store ``value`` and ``stamp`` together, and pass both back to
    ``memory_read`` when the agent reads the value. The stamp is signed by the
    sidecar with a key the agent never holds: it vouches that the value is the
    one the sidecar admitted under this key, and carries which values in it
    came from untrusted content.
    """
    decision: Decision
    # The value to store: as given on ALLOW, the sanitised value on SANITISE,
    # None on BLOCK (store nothing).
    value: Optional[str]
    # The sidecar's stamp for value; None on BLOCK.
    stamp: Optional[str]

    @property
    def stored(self) -> bool:
        """True when the write was admitted and the value should be stored."""
        return self.decision is not Decision.BLOCK


class FirewallError(Exception):
    """Base exception for ACF SDK errors."""


class FirewallConnectionError(FirewallError):
    """Raised when the transport cannot connect to the sidecar after all retries."""


class FirewallBlocked(FirewallError):
    """Raised by framework adapters when the firewall returns BLOCK.

    Unlike a plain decision return, this propagates as a real exception so
    it can halt an agent framework's execution flow (e.g. a LangGraph run).
    Carries the hook that blocked and the original decision for logging.
    """

    def __init__(self, message: str, *, hook: str | None = None) -> None:
        super().__init__(message)
        self.hook = hook
