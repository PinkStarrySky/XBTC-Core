#!/usr/bin/env python3
# Copyright (c) 2026-present The XBTC Core developers
# Distributed under the MIT software license, see the accompanying file COPYING.
"""Verify an exported reference header history, including hashes, PoW and chainwork."""
import argparse
import json
from pathlib import Path
import sys
from io import BytesIO

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "test" / "functional"))
from test_framework.messages import CBlockHeader
from test_framework.xbtc_header import header_trace


def verify(lines):
    chainwork = 0
    prev = "00" * 32
    times = []
    count = 0
    for height, line in enumerate(lines):
        row = json.loads(line)
        raw = bytes.fromhex(row["raw"])
        header = CBlockHeader()
        header.deserialize(BytesIO(raw))
        assert header.serialize() == raw
        digest = header_trace(raw)["block_hash"].hex()
        assert digest == row["hash"] and height == row["height"]
        assert prev == f"{header.hashPrevBlock:064x}"
        assert row["merkleroot"] == f"{header.hashMerkleRoot:064x}"
        assert (header.nVersion, header.nTime, header.nBits, header.nNonce) == (
            row["version"], row["time"], int(row["bits"], 16), row["nonce"])
        assert header.m_header_v2 == (height > 0) and header.m_height == height
        if height:
            assert header.m_flags & 0xc0 == 0
            assert row["nTx"] == header.m_txcount == row["txcount"]
            assert header.nTime > sorted(times)[len(times) // 2]
        times = (times + [header.nTime])[-11:]
        assert sorted(times)[len(times) // 2] == row["mediantime"]
        exponent, mantissa = divmod(header.nBits, 1 << 24)
        assert not mantissa & (1 << 23)
        target = (mantissa << (8 * exponent)) >> 24
        assert target == int(row["target"], 16)
        assert 0 < target <= (1 << 240) - 1 and int(digest, 16) <= target
        chainwork += (1 << 256) // (target + 1)
        assert chainwork == int(row["chainwork"], 16)
        prev = digest
        count = height + 1
    assert count
    print(f"{count} headers verified, tip {prev}, chainwork {chainwork:064x}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("headers", type=Path)
    args = parser.parse_args()
    with args.headers.open() as history:
        verify(history)
