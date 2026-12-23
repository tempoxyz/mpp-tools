"""Helpers for decoding fixed Solana examples."""

import hashlib


def decode58(value: str, size: int) -> bytes:
    """Decode base58, raising ValueError for invalid characters or a length other than size bytes."""
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    number = 0
    for char in value:
        number = number * 58 + alphabet.index(char)
    result = bytes(len(value) - len(value.lstrip("1"))) + number.to_bytes((number.bit_length() + 7) // 8, "big")
    if len(result) != size:
        raise ValueError(f"expected {size} bytes")
    return result


def ata(owner: bytes, program: bytes, mint: bytes, bump: int) -> bytes:
    associated = decode58("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL", 32)
    return hashlib.sha256(owner + program + mint + bytes([bump]) + associated + b"ProgramDerivedAddress").digest()
