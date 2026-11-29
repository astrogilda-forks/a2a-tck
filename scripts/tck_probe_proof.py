"""Proof harness for the transport and card-signing probe (proof branch only, never part of the pull request).

Part 1 prints the verdict of every corpus card so the unit tests can be pinned to observed behaviour.
Part 2 serves stub SUT agent cards on loopback and runs the real compatibility test file against them.
"""

from __future__ import annotations

import datetime as dt
import http.server
import ipaddress
import json
import os
import re
import ssl
import subprocess
import sys
import tempfile
import threading

from importlib.resources import files
from pathlib import Path

import agent_evidence_a2a as package

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from tck.validators.card_security import SIGNING_IDS, signing_verdicts


ROOT = Path(__file__).resolve().parent.parent
TEST_FILE = "tests/compatibility/agent_card/test_transport_and_signing.py"
TRUST = Path(str(files("agent_evidence_a2a").joinpath("data", "truststore.json")))
FAILURES: list[str] = []


def expect(label: str, got: dict[str, str], want: dict[str, str]) -> None:
    ok = all(got.get(k) == v for k, v in want.items())
    print(f"CASE {label}: {'OK' if ok else 'MISMATCH'}  got={json.dumps(got, sort_keys=True)}")
    if not ok:
        FAILURES.append(f"{label}: want {want}")


def corpus_table() -> None:
    answer = {}
    for line in files("agent_evidence_a2a").joinpath("data", "answer_key.tsv").read_text().splitlines()[1:]:
        cols = line.split("\t")
        answer[cols[0]] = cols
    print("CORPUS id expected class check | " + " ".join(SIGNING_IDS))
    for case in package.load_cards():
        for clock_name, clock in (("corpus-clock", package.corpus.CORPUS_CLOCK), ("now", None)):
            verdicts = signing_verdicts(case.served, str(TRUST), now=clock)
            cells = ["skip" if v.skipped else ("pass" if v.passed else "FAIL") for v in verdicts.values()]
            meta = answer.get(case.id, ["", "", "", ""])
            print(f"CORPUS {case.id} {case.expected} {meta[2]} {meta[3]} @{clock_name} | {' '.join(cells)}")


class Handler(http.server.BaseHTTPRequestHandler):
    body = b"{}"

    def do_GET(self) -> None:  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(self.body)))
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, *args: object) -> None:
        return


def serve_card(body: bytes) -> tuple[http.server.HTTPServer, int]:
    handler = type("H", (Handler,), {"body": body})
    server = http.server.HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, server.server_address[1]


def make_cert(directory: Path) -> tuple[Path, Path]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=2))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = directory / "cert.pem", directory / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    return cert_path, key_path


def serve_tls(cert: Path, key: Path, *, max_version: ssl.TLSVersion | None = None) -> int:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    if max_version is not None:
        context.maximum_version = max_version
    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server.server_address[1]


def run_case(sut: str, *flags: str, env: dict[str, str] | None = None) -> dict[str, str]:
    cmd = [sys.executable, "-m", "pytest", TEST_FILE, "--sut-host", sut, "-v", "-p", "no:cacheprovider", *flags]
    result = subprocess.run(cmd, cwd=ROOT, env={**os.environ, **(env or {})}, capture_output=True, text=True, timeout=300, check=False)
    verdicts = dict(re.findall(r"\[(AUTH-[A-Z0-9-]+|CARD-SIGN-\d+)\] (PASSED|FAILED|SKIPPED)", result.stdout))
    print(f"--- pytest {' '.join(flags) or '(default flags)'} against {sut}: rc={result.returncode} ---")
    print(result.stdout[-2500:])
    return verdicts


def card_for(url: str) -> bytes:
    return json.dumps({"name": "stub", "supportedInterfaces": [{"protocolBinding": "JSONRPC", "url": url}]}).encode()


def stub_cases() -> None:
    answer_rows = [line.split("\t") for line in files("agent_evidence_a2a").joinpath("data", "answer_key.tsv").read_text().splitlines()[1:]]
    cards = {c.id: c for c in package.load_cards()}
    skipped_all = dict.fromkeys(("AUTH-TLS-001", "AUTH-TLS-002", "AUTH-SERVER-001", *SIGNING_IDS), "SKIPPED")

    server, port = serve_card(card_for("http://127.0.0.1:1"))
    expect("default flags, unsigned card on plain http", run_case(f"http://127.0.0.1:{port}"), skipped_all)
    server.shutdown()

    accept = cards["kc61f6412"].served
    server, port = serve_card(accept)
    got = run_case(f"http://127.0.0.1:{port}", "--card-trust", str(TRUST))
    expect("--card-trust, corpus ACCEPT card", got, {**{k: "PASSED" for k in SIGNING_IDS}, "AUTH-TLS-001": "SKIPPED"})
    server.shutdown()

    unsigned_with_trust = serve_card(card_for("http://127.0.0.1:1"))
    got = run_case(f"http://127.0.0.1:{unsigned_with_trust[1]}", "--card-trust", str(TRUST))
    expect("--card-trust, unsigned card is skipped", got, dict.fromkeys(SIGNING_IDS, "SKIPPED"))
    unsigned_with_trust[0].shutdown()

    seen: set[str] = set()
    for row in answer_rows:
        if row[2] != "mutant" or not row[3].startswith("CARD-SIGN-0") or row[3] in seen or row[0] not in cards:
            continue
        seen.add(row[3])
        server, port = serve_card(cards[row[0]].served)
        got = run_case(f"http://127.0.0.1:{port}", "--card-trust", str(TRUST))
        failed = {k for k, v in got.items() if v == "FAILED"}
        expect(f"--card-trust, REJECT card {row[0]} ({row[1]}, targets {row[3]})", {"failed_nonempty": str(bool(failed))}, {"failed_nonempty": "True"})
        print(f"     failed requirements: {sorted(failed)}")
        server.shutdown()

    server, port = serve_card(card_for("http://127.0.0.1:1"))
    got = run_case(f"http://127.0.0.1:{port}", "--probe-transport")
    expect("--probe-transport, plain http interface", got, {"AUTH-TLS-001": "FAILED", "AUTH-TLS-002": "SKIPPED", "AUTH-SERVER-001": "SKIPPED"})
    server.shutdown()

    with tempfile.TemporaryDirectory() as tmp:
        cert, key = make_cert(Path(tmp))
        tls_port = serve_tls(cert, key)
        server, port = serve_card(card_for(f"https://127.0.0.1:{tls_port}"))
        got = run_case(f"http://127.0.0.1:{port}", "--probe-transport")
        expect("--probe-transport, TLS 1.3 server with a self-signed certificate", got, {"AUTH-TLS-001": "PASSED", "AUTH-TLS-002": "PASSED", "AUTH-SERVER-001": "FAILED"})
        got = run_case(f"http://127.0.0.1:{port}", "--probe-transport", env={"SSL_CERT_FILE": str(cert)})
        expect("--probe-transport, TLS 1.3 server whose certificate the client trusts", got, {"AUTH-TLS-001": "PASSED", "AUTH-TLS-002": "PASSED", "AUTH-SERVER-001": "PASSED"})
        server.shutdown()

        tls12_port = serve_tls(cert, key, max_version=ssl.TLSVersion.TLSv1_2)
        server, port = serve_card(card_for(f"https://127.0.0.1:{tls12_port}"))
        got = run_case(f"http://127.0.0.1:{port}", "--probe-transport", env={"SSL_CERT_FILE": str(cert)})
        expect("--probe-transport, TLS 1.2-only server", got, {"AUTH-TLS-001": "PASSED", "AUTH-TLS-002": "FAILED", "AUTH-SERVER-001": "PASSED"})
        server.shutdown()


def main() -> int:
    corpus_table()
    stub_cases()
    print(f"STUB_SUT_MISMATCHES={len(FAILURES)}")
    for line in FAILURES:
        print("MISMATCH", line)
    return 1 if FAILURES else 0


if __name__ == "__main__":
    raise SystemExit(main())
