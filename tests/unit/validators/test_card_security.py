"""Unit tests for the transport and signing verdicts decided by the optional agent-evidence-a2a package."""

from __future__ import annotations

import ssl

from importlib.resources import files
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from tck.validators.card_security import (
    SIGNING_IDS,
    TRANSPORT_IDS,
    probe_urls,
    signing_verdicts,
    skipped_all,
    transport_verdicts,
)


if TYPE_CHECKING:
    from collections.abc import Callable

package = pytest.importorskip("agent_evidence_a2a", reason="install the security extra")

HTTPS = "https://127.0.0.1:8443/a2a"
MIN_REJECTED_FAILING = 20


def _session(version: ssl.TLSVersion, *, verified: bool) -> package.TlsHandshakeResult:
    return package.TlsHandshakeResult(connected=True, negotiated_version=version, cert_verified=verified, detail="TLS_AES_256_GCM_SHA384")


def _observe(result: package.TlsHandshakeResult) -> Callable[[list[str], int, str], package.TlsHandshakeResult]:
    """An observer that returns the given handshake result for any address."""
    return lambda addresses, port, server_name: result


def test_probe_urls_keeps_distinct_http_urls_and_leaves_grpc_targets() -> None:
    """Only distinct http(s) interface URLs are probed; gRPC targets and malformed entries are left out."""
    card = {
        "supportedInterfaces": [
            {"protocolBinding": "JSONRPC", "url": HTTPS},
            {"protocolBinding": "HTTP+JSON", "url": HTTPS},
            {"protocolBinding": "GRPC", "url": "agent.example:50051"},
            {"protocolBinding": "JSONRPC", "url": "http://localhost:9999"},
            "not-an-interface",
        ]
    }
    assert probe_urls(card) == sorted({HTTPS, "http://localhost:9999"})
    assert probe_urls({}) == []


def test_modern_verified_session_passes_all_three() -> None:
    """A TLS 1.3 session with a verified chain passes the three transport requirements."""
    verdicts = transport_verdicts([HTTPS], observe=_observe(_session(ssl.TLSVersion.TLSv1_3, verified=True)))
    assert set(verdicts) == set(TRANSPORT_IDS)
    assert all(v.passed and not v.skipped for v in verdicts.values())


def test_tls_12_and_unverified_chain_fail_the_two_session_requirements_only() -> None:
    """TLS 1.2 and an unverified chain fail AUTH-TLS-002 and AUTH-SERVER-001 but not AUTH-TLS-001."""
    verdicts = transport_verdicts([HTTPS], observe=_observe(_session(ssl.TLSVersion.TLSv1_2, verified=False)))
    assert verdicts["AUTH-TLS-001"].passed
    assert not verdicts["AUTH-TLS-002"].passed
    assert not verdicts["AUTH-SERVER-001"].passed
    assert "TLSv1_2" in verdicts["AUTH-TLS-002"].errors[0]


def test_plaintext_interface_fails_tls_001_and_leaves_the_session_requirements_unjudged() -> None:
    """A plaintext interface fails AUTH-TLS-001 and leaves the two session requirements skipped."""
    verdicts = transport_verdicts(["http://127.0.0.1:9999"])
    assert not verdicts["AUTH-TLS-001"].passed
    assert "plaintext" in verdicts["AUTH-TLS-001"].errors[0]
    assert verdicts["AUTH-TLS-002"].skipped
    assert verdicts["AUTH-SERVER-001"].skipped


def test_one_violating_interface_fails_the_requirement_for_the_whole_card() -> None:
    """One plaintext interface among TLS ones fails AUTH-TLS-001 for the whole card."""
    verdicts = transport_verdicts([HTTPS, "http://127.0.0.1:9999"], observe=_observe(_session(ssl.TLSVersion.TLSv1_3, verified=True)))
    assert not verdicts["AUTH-TLS-001"].passed
    assert verdicts["AUTH-TLS-002"].passed


def test_a_network_fault_is_skipped_and_never_read_as_a_weak_posture() -> None:
    """A network fault skips the session requirements instead of reading as a weak posture."""
    fault = package.TlsHandshakeResult(
        connected=False,
        negotiated_version=None,
        cert_verified=False,
        detail="connection refused",
        error_kind=package.HandshakeErrorKind.NETWORK,
    )
    verdicts = transport_verdicts([HTTPS], observe=_observe(fault))
    assert verdicts["AUTH-TLS-001"].passed
    assert verdicts["AUTH-TLS-002"].skipped
    assert verdicts["AUTH-SERVER-001"].skipped


def test_no_url_skips_every_transport_requirement() -> None:
    """A card with no probeable URL skips every transport requirement."""
    verdicts = transport_verdicts([])
    assert set(verdicts) == set(TRANSPORT_IDS)
    assert all(v.skipped and not v.passed for v in verdicts.values())


def test_skipped_all_names_the_reason_for_each_id() -> None:
    """skipped_all gives every requirement id the same skip reason."""
    verdicts = skipped_all(SIGNING_IDS, "why")
    assert {v.errors for v in verdicts.values()} == {("why",)}


@pytest.fixture(scope="module")
def trust_path(tmp_path_factory: pytest.TempPathFactory) -> str:
    """A writable copy of the package's bundled trust store."""
    path = tmp_path_factory.mktemp("trust") / "truststore.json"
    path.write_bytes(Path(str(files("agent_evidence_a2a").joinpath("data", "truststore.json"))).read_bytes())
    return str(path)


def test_every_accepted_corpus_card_passes_or_is_skipped_as_unsigned(trust_path: str) -> None:
    """No corpus card marked ACCEPT fails a signing requirement."""
    for case in package.load_cards():
        if case.expected != "ACCEPT":
            continue
        verdicts = signing_verdicts(case.served, trust_path, now=package.corpus.CORPUS_CLOCK)
        assert all(v.passed or v.skipped for v in verdicts.values()), case.id


def test_every_rejected_corpus_card_fails_a_signing_requirement_or_is_skipped_as_unsigned(trust_path: str) -> None:
    """Every corpus card marked REJECT fails a signing requirement or is skipped as unsigned, and enough of them fail."""
    failing = 0
    for case in package.load_cards():
        if case.expected != "REJECT":
            continue
        verdicts = signing_verdicts(case.served, trust_path, now=package.corpus.CORPUS_CLOCK)
        assert any(not v.passed for v in verdicts.values()) or all(v.skipped for v in verdicts.values()), case.id
        failing += any(not v.passed and not v.skipped for v in verdicts.values())
    assert failing >= MIN_REJECTED_FAILING
