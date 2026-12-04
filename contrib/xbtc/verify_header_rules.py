#!/usr/bin/env python3
# Copyright (c) 2026-present The XBTC Core developers
# Distributed under the MIT software license, see the accompanying file COPYING.
"""Differential header validation on loopback-only regtest with premined templates."""
import argparse
import copy
from pathlib import Path
import sys
import tempfile

from rehearsal import Node, RPCError, verify_namespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "test" / "functional"))
from test_framework.address import ADDRESS_BCRT1_UNSPENDABLE
from test_framework.messages import CBlock, CBlockHeader, from_hex, uint256_from_compact


def rejected(node, method, data, expected):
    try:
        result = node.call(method, data)
    except RPCError as e:
        result = str(e)
    assert expected in str(result), (method, expected, result)


def run(args):
    verify_namespace()
    out = Path(tempfile.mkdtemp(prefix="header-rules-", dir=args.workdir))
    nodes = [Node(binary, out / str(i), 38800 + i * 10, True)
             for i, binary in enumerate([args.core, args.reference])]
    try:
        for node in nodes:
            node.start()
        for mode in range(4):
            producer = nodes[mode % 2]
            block = from_hex(CBlock(), producer.call("generateblock", ADDRESS_BCRT1_UNSPENDABLE, [], False)["hex"])
            block.m_flags = 0x38 | 4 | mode
            block.m_nonce2 = 0x1234abcd
            block.m_nonce3 = 0xbeefbabe
            block.m_time_offset = block.nTime + 123  # subtraction and addition wrap
            block.m_extranonce = (1 << 127) + 99
            block.m_xor_key = (1 << 83) + 1
            block.m_xor_key_mask_clear_bits = [0, 7, 8, 255][mode]
            block.m_mm_rhs = (1 << 241) + 15
            block.solve()
            header = CBlockHeader(block).serialize()
            if mode == 0:
                for n in nodes:
                    for length in (4, 79, 80, 83, 163):
                        rejected(n, "submitheader", header[:length].hex(), "Block header decode failed")
                for attr, value, reason in (
                        ("m_flags", 64, "bad-flags-highbits"),
                        ("m_flags", 128, "bad-flags-highbits"),
                        ("m_height", block.m_height + 1, "bad-header-height"),
                        ("m_header_v2", False, "bad-version-blake2b"),
                        ("nBits", 0x2070ffff, "bad-diffbits"),
                        ("nTime", producer.call("getblockheader", producer.call("getbestblockhash"))["time"], "time-too-old")):
                    invalid = copy.deepcopy(block)
                    setattr(invalid, attr, value)
                    if not invalid.m_header_v2:
                        invalid.m_flags = 0
                    invalid.solve()
                    for n in nodes:
                        rejected(n, "submitheader", CBlockHeader(invalid).serialize().hex(), reason)
                invalid = copy.deepcopy(block)
                while invalid.hash_int <= uint256_from_compact(invalid.nBits):
                    invalid.nNonce += 1
                for n in nodes:
                    rejected(n, "submitheader", CBlockHeader(invalid).serialize().hex(), "high-hash")
                invalid = copy.deepcopy(block)
                invalid.m_txcount += 1
                invalid.solve()
                for n in nodes:
                    rejected(n, "submitblock", invalid.serialize().hex(), "bad-txnlist-size")
            for n in nodes:
                assert n.call("submitheader", header.hex()) is None
                assert n.call("submitblock", block.serialize().hex()) is None
                assert n.call("getbestblockhash") == block.hash_hex
                assert n.call("getblockheader", block.hash_hex, False) == header.hex()
                fields = n.call("getblockheader", block.hash_hex)
                assert fields["time"] == block.nTime and fields["time_offset"] == block.m_time_offset
                assert fields["header_flags"] == block.m_flags and fields["txcount"] == len(block.vtx)
        print("Matched 4 extended profiles, 8 invalid header/body variants and 5 truncated lengths per node")
    finally:
        for n in nodes:
            n.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("core", type=Path)
    parser.add_argument("reference", type=Path)
    parser.add_argument("workdir", type=Path)
    run(parser.parse_args())
