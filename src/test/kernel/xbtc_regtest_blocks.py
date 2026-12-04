#!/usr/bin/env python3
# Copyright (c) 2026-present The XBTC Core developers
# Distributed under the MIT software license, see the accompanying file COPYING.
"""Re-mine the kernel's signed Bitcoin fixture on the XBTC regtest chain."""

from io import BytesIO
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "test/functional"))
from test_framework.blocktools import COINBASE_MATURITY, create_block, script_BIP34_coinbase_height
from test_framework.messages import CBlock, COIN


def generate(source, output):
    blocks = []
    for raw in re.findall(r'^"([0-9a-f]+)"', source.read_text(), re.MULTILINE):
        block = CBlock()
        block.deserialize(BytesIO(bytes.fromhex(raw)))
        blocks.append(block)

    # The first signed spend, in block 102, spends block 1. All signed
    # coinbase inputs in the fixture refer to the first 23 blocks. Keep these
    # transactions byte-for-byte, and mature them before replaying the spends.
    padding = COINBASE_MATURITY - 100
    genesis = int("68695de196859881d3687c6e78859c63bad530020a9555289418b43d9c799dd2", 16)
    prev = genesis
    with output.open("w", encoding="ascii") as f:
        f.write("#include <array>\n#include <string_view>\n")
        f.write(f"inline constexpr unsigned XBTC_MATURITY_PADDING{{{padding}}};\n")
        f.write(f"inline constexpr std::array<std::string_view, {len(blocks) + padding}> XBTC_REGTEST_BLOCK_DATA{{\n")
        for height in range(1, len(blocks) + padding + 1):
            timestamp = blocks[0].nTime + height - 1
            if 101 < height <= 101 + padding:
                block = create_block(prev, height=height, ntime=timestamp, version=0x20000000)
            else:
                original_height = height if height <= 101 else height - padding
                block = blocks[original_height - 1]
                block.nTime = timestamp
                block.hashPrevBlock = prev
                if height != original_height:
                    coinbase = block.vtx[0]
                    coinbase.vin[0].scriptSig = script_BIP34_coinbase_height(height)
                    coinbase.vout[0].nValue = (50 * COIN) >> (height // 150)
                    block.hashMerkleRoot = block.calc_merkle_root()
            block.nNonce = 0
            block.solve()
            prev = block.hash_int
            raw = block.serialize().hex()
            f.write(f'std::string_view{{"{raw}", {len(raw)}}},\n')
        f.write("};\n")


if __name__ == "__main__":
    generate(Path(sys.argv[1]), Path(sys.argv[2]))
