"""Verify a GQ proof of knowledge of a cube root of Knuth's first ciphertext."""

import argparse
from hashlib import sha256
from math import gcd
from pathlib import Path
import sys

from verify import (
    ACCOUNT_LABEL,
    CHALLENGE_BYTES,
    CHALLENGE_COUNT,
    INTEGER_BYTES,
    MAX_ACCOUNT_BYTES,
    ROUNDS,
    load_knuth,
)

MAGIC = b"KGQ\x03"
DOMAIN = b"Knuth/newn/GQ/x1\x00"
HEADER_BYTES = len(MAGIC) + 2
RESPONSE_BYTES = ROUNDS * INTEGER_BYTES
MAX_PROOF_BYTES = HEADER_BYTES + MAX_ACCOUNT_BYTES + CHALLENGE_BYTES + RESPONSE_BYTES


def encode(value: int) -> bytes:
    return value.to_bytes(INTEGER_BYTES, "big")


def challenge_digits(challenge: int) -> list[int]:
    digits = [0] * ROUNDS
    for index in reversed(range(ROUNDS)):
        challenge, digits[index] = divmod(challenge, 3)
    return digits


def transcript_hash(account: bytes, modulus: int, ciphertext: int):
    return sha256(DOMAIN + MAGIC + len(account).to_bytes(2, "big") + account
                  + encode(modulus) + encode(ciphertext))


def challenge_value(digest) -> int:
    return int.from_bytes(digest.digest(), "big") % CHALLENGE_COUNT


def verify(proof: bytes) -> str:
    if not proof.startswith(MAGIC):
        raise ValueError("Unrecognized x1 proof format.")
    account_size = int.from_bytes(proof[len(MAGIC):HEADER_BYTES], "big")
    account_end = HEADER_BYTES + account_size
    response_start = account_end + CHALLENGE_BYTES
    if not 1 <= account_size <= MAX_ACCOUNT_BYTES or len(proof) != response_start + RESPONSE_BYTES:
        raise ValueError("Invalid account length or proof size.")
    account = proof[HEADER_BYTES:account_end]
    if not ACCOUNT_LABEL.fullmatch(account):
        raise ValueError("Invalid account label.")
    challenge = int.from_bytes(proof[account_end:response_start], "big")
    if challenge >= CHALLENGE_COUNT:
        raise ValueError("Challenge out of range.")

    modulus, ciphertext, _ = load_knuth()
    inverse = pow(ciphertext, -1, modulus)
    digest = transcript_hash(account, modulus, ciphertext)
    for index, digit in enumerate(challenge_digits(challenge)):
        offset = response_start + index * INTEGER_BYTES
        response = int.from_bytes(proof[offset:offset + INTEGER_BYTES], "big")
        if not 0 < response < modulus or gcd(response, modulus) != 1:
            raise ValueError("A response is outside the group of units.")
        commitment = pow(response, 3, modulus) * pow(inverse, digit, modulus) % modulus
        digest.update(encode(commitment))
    if challenge_value(digest) != challenge:
        raise ValueError("The reconstructed commitments produce a different challenge.")
    return account.decode("ascii")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("proof", type=Path)
    parser.add_argument("--expect-account", "--expect-statement", help="Require this exact account label.")
    args = parser.parse_args()
    try:
        with args.proof.open("rb") as source:
            account = verify(source.read(MAX_PROOF_BYTES + 1))
        if args.expect_account is not None and account != args.expect_account:
            raise ValueError("The proof is bound to a different account.")
    except (OSError, ValueError) as error:
        print(f"INVALID: {error}", file=sys.stderr)
        return 1
    print("VALID: proof of knowledge of a modular cube root of Knuth's first ciphertext.")
    print(f"Bound account: {account}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
