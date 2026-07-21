# /// script
# requires-python = ">=3.11"
# dependencies = ["http-message-signatures==0.5.0", "requests"]
# ///
"""Verify JSONL HTTP signature cases with pyauth/http-message-signatures.

Read cases from stdin by default, or pass one JSONL file path explicitly.
Each input line produces exactly one JSON result line.
"""

import base64
import json
import sys
from collections.abc import Iterator

from http_message_signatures import HTTPMessageVerifier, HTTPSignatureKeyResolver, algorithms
from requests.structures import CaseInsensitiveDict


ALGS = {
    "hmac-sha256": algorithms.HMAC_SHA256,
    "ed25519": algorithms.ED25519,
    "ecdsa-p256-sha256": algorithms.ECDSA_P256_SHA256,
    "rsa-pss-sha512": algorithms.RSA_PSS_SHA512,
    "rsa-v1_5-sha256": algorithms.RSA_V1_5_SHA256,
}


class FakeRequest:
    def __init__(self, case: dict) -> None:
        self.method = case["method"]
        self.url = case["url"]
        self.headers = CaseInsensitiveDict()

        for name, value in case["headers"]:
            if name in self.headers:
                self.headers[name] += ", " + value
            else:
                self.headers[name] = value


class Resolver(HTTPSignatureKeyResolver):
    def __init__(self, case: dict) -> None:
        self.case = case

    def resolve_public_key(self, key_id: str) -> bytes:
        return base64.b64decode(self.case["key_b64"])


def input_lines() -> Iterator[str]:
    if len(sys.argv) == 1:
        yield from sys.stdin
        return

    if len(sys.argv) == 2:
        with open(sys.argv[1], encoding="utf-8") as source:
            yield from source
        return

    raise SystemExit(f"usage: {sys.argv[0]} [cases.jsonl]")


def verify_case(case: dict) -> dict:
    verifier = HTTPMessageVerifier(
        signature_algorithm=ALGS[case["alg"]], key_resolver=Resolver(case)
    )
    verifier.verify(FakeRequest(case))
    return {"ok": True}


def main() -> None:
    for line in input_lines():
        try:
            result = verify_case(json.loads(line))
        except Exception as exc:  # noqa: BLE001 - report without breaking the JSONL stream
            result = {"ok": False, "error": repr(exc)}

        print(json.dumps(result), flush=True)


if __name__ == "__main__":
    main()
