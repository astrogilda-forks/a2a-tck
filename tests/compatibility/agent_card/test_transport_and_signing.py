"""Transport posture and served-card signature tests, decided by the optional ``agent-evidence-a2a`` package.

Requirements tested:
    AUTH-TLS-001, AUTH-TLS-002, AUTH-SERVER-001 (every http(s) ``supportedInterfaces`` URL),
    CARD-SIGN-001, CARD-SIGN-002, CARD-SIGN-003, CARD-SIGN-004 (the Agent Card bytes the server sent).

Both groups need ``uv sync --extra security`` and are opt-in, because they depend on how the SUT is deployed:

* ``--probe-transport`` opens one TLS session per interface URL, loopback and private addresses included.
  A SUT served over plain ``http://`` on localhost fails AUTH-TLS-001, so the default is to skip.
* ``--card-trust PATH`` verifies the card's signatures against the pinned keys in PATH.

An unrun check is recorded as skipped with its reason, never as a pass.
"""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from tck.requirements.registry import get_requirement_by_id
from tck.validators.card_security import (
    SIGNING_IDS,
    TRANSPORT_IDS,
    SecurityVerdict,
    probe_urls,
    signing_verdicts,
    skipped_all,
    transport_verdicts,
)
from tests.compatibility.markers import core, must, should


@pytest.fixture(scope="session")
def transport_results(request: pytest.FixtureRequest, agent_card: dict[str, Any]) -> dict[str, SecurityVerdict]:
    """Probe every http(s) interface once, or skip when ``--probe-transport`` is absent."""
    if not request.config.getoption("--probe-transport"):
        return skipped_all(TRANSPORT_IDS, "pass --probe-transport to probe the declared interfaces over TLS")
    return transport_verdicts(probe_urls(agent_card))


@pytest.fixture(scope="session")
def signing_results(request: pytest.FixtureRequest, sut_host: str) -> dict[str, SecurityVerdict]:
    """Verify the served card once, or skip when ``--card-trust`` is absent."""
    trust_path = request.config.getoption("--card-trust")
    if trust_path is None:
        return skipped_all(SIGNING_IDS, "pass --card-trust to verify the card signatures")
    response = httpx.get(f"{sut_host.rstrip('/')}/.well-known/agent-card.json")
    response.raise_for_status()
    return signing_verdicts(response.content, trust_path)


def _decide(compatibility_collector: Any, req_id: str, verdict: SecurityVerdict) -> None:
    req = get_requirement_by_id(req_id)
    compatibility_collector.record(
        requirement_id=req.id,
        transport="agent_card",
        level=req.level.value,
        passed=verdict.passed,
        errors=list(verdict.errors),
        skipped=verdict.skipped,
    )
    if verdict.skipped:
        pytest.skip("; ".join(verdict.errors))
    assert verdict.passed, f"{req.id} [{req.title}]: {'; '.join(verdict.errors)} (see {req.spec_url})"


@core
@must
@pytest.mark.parametrize("req_id", ["AUTH-TLS-001"])
def test_declared_interfaces_use_tls(
    req_id: str, transport_results: dict[str, SecurityVerdict], compatibility_collector: Any
) -> None:
    """AUTH-TLS-001: every declared http(s) interface is served over TLS."""
    _decide(compatibility_collector, req_id, transport_results[req_id])


@core
@should
@pytest.mark.parametrize("req_id", ["AUTH-TLS-002", "AUTH-SERVER-001"])
def test_declared_interfaces_tls_posture(
    req_id: str, transport_results: dict[str, SecurityVerdict], compatibility_collector: Any
) -> None:
    """AUTH-TLS-002, AUTH-SERVER-001: TLS 1.3 or later, and a certificate chain that verifies."""
    _decide(compatibility_collector, req_id, transport_results[req_id])


@core
@must
@pytest.mark.parametrize("req_id", SIGNING_IDS)
def test_served_card_signatures(
    req_id: str, signing_results: dict[str, SecurityVerdict], compatibility_collector: Any
) -> None:
    """CARD-SIGN-001..004: the card's signatures verify over the bytes the server sent."""
    _decide(compatibility_collector, req_id, signing_results[req_id])
