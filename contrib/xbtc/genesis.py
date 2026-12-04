#!/usr/bin/env python3
# Copyright (c) 2026-present The XBTC Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Serialize XBTC mainnet genesis independently of the node."""
import hashlib
import json
import struct


def hash256(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def small_vector(data):
    assert len(data) < 76  # direct push and one-byte CompactSize here
    return bytes([len(data)]) + data


def genesis():
    headline = b'Bitcoin Knots Cash 16/Sep/2026 A fair BLAKE2b launch for all pools'
    pubkey = bytes.fromhex('04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb'
                           '649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f')
    script_sig = bytes.fromhex('04ffff001d0104') + small_vector(headline)
    coinbase = (struct.pack('<IB', 1, 1) + bytes(32) + bytes.fromhex('ffffffff') +
                small_vector(script_sig) + bytes.fromhex('ffffffff01') +
                struct.pack('<Q', 50 * 10**8) + small_vector(small_vector(pubkey) + b'\xac') +
                bytes(4))
    merkle = hash256(coinbase)
    header = struct.pack('<I32s32sIII', 1, bytes(32), merkle, 1790871200, 0x1e0ffff0, 2723545)
    digest = hash256(header)
    target = 0x0ffff0 << (8 * (0x1e - 3))
    assert int.from_bytes(digest, 'little') <= target
    assert digest[::-1].hex() == '00000ff9aecbde095b1baaae5f725db579251deb1e83f30c1aa5c5afd0cd6815'
    assert merkle[::-1].hex() == 'd1e7eaf41cf7d8f71038b6944e7464f378fb039864fdeba0a7222a76f17152a8'
    return dict(block=(header + b'\x01' + coinbase).hex(), header=header.hex(), transaction=coinbase.hex(),
                txid=merkle[::-1].hex(), merkle_root=merkle[::-1].hex(), hash=digest[::-1].hex(),
                target=f'{target:064x}')


if __name__ == '__main__':
    print(json.dumps(genesis(), indent=2))
