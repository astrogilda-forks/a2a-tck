"""Transport posture and Agent Card signature verdicts, decided by the optional ``agent-evidence-a2a`` package.

Install it with the ``security`` extra (``uv sync --extra security``). Nothing here imports the package at module
load, so a TCK installed without the extra still imports, and the callers record each requirement as skipped.

Requirements decided:
    AUTH-TLS-001, AUTH-TLS-002, AUTH-SERVER-001 (one TLS session per declared HTTP interface URL),
    CARD-SIGN-001, CARD-SIGN-002, CARD-SIGN-003, CARD-SIGN-004 (the Agent Card bytes the server sent).
"""

from __future__ import annotations

import json

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit


if TYPE_CHECKING:
    from collections.abc import Iterable
    from datetime import datetime


TRANSPORT_IDS = ("AUTH-TLS-001", "AUTH-TLS-002", "AUTH-SERVER-001")
SIGNING_IDS = ("CARD-SIGN-001", "CARD-SIGN-002", "CARD-SIGN-003", "CARD-SIGN-004")

MISSING_PACKAGE = "install the security extra (uv sync --extra security) to decide this requirement"


@dataclass(frozen=True)
class SecurityVerdict:
    """One requirement's verdict: passed, failed with ``errors``, or skipped with the reason in ``errors``."""

    passed: bool
    skipped: bool = False
    errors: tuple[str, ...] = ()


def skipped_all(ids: Iterable[str], reason: str) -> dict[str, SecurityVerdict]:
    """Return a skipped verdict, carrying ``reason``, for every id."""
    return {req_id: SecurityVerdict(passed=False, skipped=True, errors=(reason,)) for req_id in ids}


def probe_urls(agent_card: dict[str, Any]) -> list[str]:
    """Return the distinct http(s) ``supportedInterfaces`` URLs; a bare ``host:port`` gRPC target is not probed."""
    urls: set[str] = set()
    for interface in agent_card.get("supportedInterfaces", []):
        url = interface.get("url") if isinstance(interface, dict) else None
        if isinstance(url, str) and urlsplit(url).scheme.lower() in {"http", "https"}:
            urls.add(url)
    return sorted(urls)


def transport_verdicts(urls: list[str], *, observe: Any = None) -> dict[str, SecurityVerdict]:
    """Judge the three transport requirements over every URL, one TLS session per URL.

    A requirement fails when any URL violates it, is skipped when no URL gave a verdict, and passes otherwise.
    ``observe`` replaces the live TLS handshake (a test seam); the default dials each URL, loopback and private
    addresses included, so run it only against a SUT you own.
    """
    try:
        import agent_evidence_a2a as package
    except ImportError:
        return skipped_all(TRANSPORT_IDS, MISSING_PACKAGE)
    if not urls:
        return skipped_all(TRANSPORT_IDS, "the agent card declares no http(s) interface URL to probe")
    errors: dict[str, list[str]] = {req_id: [] for req_id in TRANSPORT_IDS}
    unjudged: dict[str, list[str]] = {req_id: [] for req_id in TRANSPORT_IDS}
    met: dict[str, int] = dict.fromkeys(TRANSPORT_IDS, 0)
    for url in urls:
        for result in package.probe(url, allow_local=True, observe=observe).results:
            req_id = str(result.requirement)
            if result.outcome == package.Outcome.VIOLATED:
                errors[req_id].append(result.detail)
            elif result.outcome == package.Outcome.NOT_ASSESSED:
                unjudged[req_id].append(result.detail)
            elif result.outcome == package.Outcome.MET:
                met[req_id] += 1
    verdicts: dict[str, SecurityVerdict] = {}
    for req_id in TRANSPORT_IDS:
        if errors[req_id]:
            verdicts[req_id] = SecurityVerdict(passed=False, errors=tuple(errors[req_id]))
        elif unjudged[req_id] or not met[req_id]:
            reason = tuple(unjudged[req_id]) or ("no declared interface carries a TLS session to judge",)
            verdicts[req_id] = SecurityVerdict(passed=False, skipped=True, errors=reason)
        else:
            verdicts[req_id] = SecurityVerdict(passed=True)
    return verdicts


def signing_verdicts(served: bytes, trust_path: str, *, now: datetime | None = None) -> dict[str, SecurityVerdict]:
    """Judge the four signing requirements over the bytes the server sent, against a pinned trust store.

    The verifier recomputes the signed payload from ``served`` and never re-serialises the card. An unsigned card
    has nothing to verify, so every requirement is skipped.
    """
    try:
        import agent_evidence_a2a as package
    except ImportError:
        return skipped_all(SIGNING_IDS, MISSING_PACKAGE)
    try:
        card = json.loads(served)
    except ValueError:
        card = None
    if isinstance(card, dict) and not card.get("signatures"):
        return skipped_all(SIGNING_IDS, "the served agent card carries no signatures, so there is nothing to verify")
    verdict = package.verify_served_card(served, package.TrustStore.from_file(trust_path), now=now)
    verdicts: dict[str, SecurityVerdict] = {}
    for req_id in SIGNING_IDS:
        errors = tuple(f.message for f in verdict.findings if f.check_id == req_id and f.severity == "error")
        verdicts[req_id] = SecurityVerdict(passed=not errors, errors=errors)
    return verdicts
