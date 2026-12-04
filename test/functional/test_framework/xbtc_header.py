# Copyright (c) 2026-present The XBTC Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Decode and hash complete XBTC headers with the Python standard library."""

import hashlib
import struct

# Fixed-width little-endian wire fields. Hashes/blobs retain their wire order.
LEGACY = struct.Struct("<I32s32sIII")
EXTENSION = struct.Struct("<II16sIHBB16si32s")
U32 = struct.Struct("<I")


def tagged_sha256(tag, payload):
    prefix = hashlib.sha256(tag.encode("ascii")).digest()
    return hashlib.sha256(prefix * 2 + payload).digest()


def header_trace(wire):
    """Return hashing intermediates as raw bytes. block_hash is in display order."""
    version, prev, merkle, timestamp, bits, nonce1 = LEGACY.unpack_from(wire)
    if not version & (1 << 31):
        if len(wire) != LEGACY.size:
            raise ValueError("unexpected data after legacy header")
        return {"block_hash": hashlib.sha256(hashlib.sha256(wire).digest()).digest()[::-1]}

    nonce2, nonce3, extra, offset, count, flags, clear_bits, key, height, rhs = EXTENSION.unpack(wire[LEGACY.size:])
    key_hash = tagged_sha256("Bitcoin block hash PoW XOR key", key)
    mask = 0
    if any(key):
        full_mask = tagged_sha256("Bitcoin block hash PoW XOR mask", key)
        mask = int.from_bytes(full_mask, "big") & ((1 << (256 - clear_bits)) - 1)

    hidden_prev = tagged_sha256("Bitcoin prevblock header, hashed", prev[::-1])
    h1 = tagged_sha256("Bitcoin block header 1", b"".join((
        U32.pack(version), prev[::-1], struct.pack("<i", height), merkle,
        struct.pack("<IBIIBB", timestamp, 0, bits, count, flags, clear_bits), key_hash,
    )))
    h2 = tagged_sha256("Merge-mining hook", h1 + bytes(32) + rhs)
    pool_preimage = bytes(4) + h2 + extra
    pool_digest = hashlib.blake2b(pool_preimage, digest_size=32).digest()
    nonces = struct.pack("<IIII", nonce1, nonce2, offset, nonce3)
    mode = flags & 3
    if mode == 0:
        mining_preimage = bytes(6) + hidden_prev[6:] + nonces + pool_digest
    elif mode == 1:
        mining_preimage = struct.pack("<IIII", nonce1, nonce2, nonce3, offset) + pool_digest + h2
    else:
        mining_preimage = bytes(48 if mode == 2 else 80) + h2 + nonces + pool_digest
    digest = hashlib.blake2b(mining_preimage, digest_size=32).digest()
    block_hash = (int.from_bytes(digest, "big") ^ mask).to_bytes(32, "big")
    return dict(xor_key_hash=key_hash, xor_mask=mask.to_bytes(32, "big"), hidden_prev=hidden_prev,
                h1=h1, h2=h2, pool_preimage=pool_preimage, pool_digest=pool_digest,
                mining_preimage=mining_preimage, mining_digest=digest, block_hash=block_hash)
