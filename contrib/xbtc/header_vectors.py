#!/usr/bin/env python3
# Copyright (c) 2026-present The XBTC Core developers
# Distributed under the MIT software license, see the accompanying file COPYING.
"""Print deterministic XBTC block header vectors, including intermediate hash preimages."""
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "test" / "functional"))
from test_framework.xbtc_header import EXTENSION, LEGACY, header_trace
from genesis import genesis


# Captured by read-only RPC from the supplied v0.2.2-xbtc node.
REAL_HEADERS = [
    (1, "00000000003fd4ac5f00dff3831096d9d32d6912e9377e144e7e12d88ff0c387",
        "000000a01568cdd0afc5a51a0cf3831eeb1d2579b55d725faeaa1b5b09decbaef90f0000859d25a30b"
        "3244f531f5b9f78b3271e517dde55674d7b295bffdd82364fdeb8741a1be6a28f60f1e590629c10000"
        "000041a1be6a00000000b08cf00d5c02000000000000000000000100002aa502d8139990c55239ab46"
        "274423fd24010000000000000000000000000000000000000000000000000000000000000000000000"),
    (4320, "00000000000f7771e1123cad506002840a6cecf0c5909a2a9b9e554a89c513c2",
        "040000a0d466a15c568716336c4e39ba36b6fcff6b64a67b45e69241b241220000000000d6025e01d9"
        "b7341629188b908713654b02473ccfeb32e936b2fff11aa630124e58e0be6a7c17231cb7c08641c85b"
        "1f3b0000000000000000b10cf004010000000000000058e0be6a0100002a0e8925e2cb9cc12be99600"
        "59cfcc4cb8e01000000000000000000000000000000000000000000000000000000000000000000000"),
    (19777, "0000000000000030c3bb838518aa7a295596b3cfa5a8384cb6dfd724f3b02f1c",
        "040000a0c5b9322db842d7d3491d3cd1b9f915927fc1291d4507c1c02d00000000000000267a08bd62"
        "d7cbd30c9997146b48a4b699d4ca1bf0b39332268e5d8506d5060db037136bb2ae001a15017cb38eaa"
        "01d0b037136b00000000800024ac1f0000000000000000000000010000000000000000000000000000"
        "0000000000414d00000000000000000000000000000000000000000000000000000000000000000000"),
]


def make_vector(label, raw):
    values = header_trace(raw)
    bits = LEGACY.unpack_from(raw)[4]
    target = (bits & 0x7fffff) << (8 * ((bits >> 24) - 3))
    return dict(name=label, wire=raw.hex(), target=f"{target:064x}",
                meets_target=int.from_bytes(values["block_hash"], "big") <= target,
                **{k: v.hex() for k, v in values.items()})


def vectors():
    yield make_vector("genesis", bytes.fromhex(genesis()["header"]))
    for height, expected_hash, wire in REAL_HEADERS:
        vector = make_vector(f"mainnet-{height}", bytes.fromhex(wire))
        assert vector["block_hash"] == expected_hash
        yield vector
    for mode in range(4):
        # Distinct byte patterns reveal transposition, padding and endian errors.
        # With the offset flag selected the effective timestamp wraps to 0x19.
        base = LEGACY.pack(0xa0012345, bytes(range(32)), bytes(range(32, 64)),
                           0xfffffff0, 0x207fffff, 0x76543210)
        extension = EXTENSION.pack(0x01234567, 0x89abcdef, bytes(range(16)), 41,
                                   0x0234, (4 if mode % 2 else 0) | 0x38 | mode,
                                   (0, 7, 8, 255)[mode], bytes(range(16, 32)),
                                   1234567, bytes(range(64, 96)))
        yield make_vector(f"synthetic-mode-{mode}", base + extension)


if __name__ == "__main__":
    print(json.dumps(list(vectors()), indent=2))
