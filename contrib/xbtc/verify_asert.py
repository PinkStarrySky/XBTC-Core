#!/usr/bin/env python3
# Copyright (c) 2026-present The XBTC Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Compare C++ ASERT output streams with the independent Python oracle."""
import argparse
import json
import struct
import subprocess

from asert import GENESIS_TIME, both_bits


def verify(binaries, history=None, runner=None):
    if history:
        rows = [json.loads(line) for line in history]
        stdin = ''.join(f"{r['height']} {r['time']}\n" for r in rows[:-1]).encode()
        deviations = (r['time'] - GENESIS_TIME - 600 * (r['height'] + 1) for r in rows[:-1])
    else:
        stdin = None
        deviations = range(-172801, 2592002)
    streams = []
    for index, binary in enumerate(binaries):
        command = [runner, binary] if index and runner else [binary]
        if history:
            command.append('history')
        result = subprocess.run(command, input=stdin, check=True, stdout=subprocess.PIPE)
        streams.append(result.stdout)
    count = 0
    for i, d in enumerate(deviations):
        legacy, corrected = both_bits(d)
        expected = [legacy, legacy, corrected]
        if history:
            assert int(rows[i + 1]['bits'], 16) == legacy
            assert rows[i + 1]['previousblockhash'] == rows[i]['hash']
        for binary, stream, bits in zip(binaries, streams, expected, strict=True):
            actual, = struct.unpack_from('<I', stream, i * 4)
            if actual != bits:
                raise ValueError(f'{binary}, D={d}: got {actual:08x}, expected {bits:08x}')
        count += 1
    assert all(len(s) == 4 * count for s in streams)
    print(f'{count} inputs verified across all three C++ implementations and Python')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binaries', nargs=3, metavar='EXECUTABLE',
                        help='reference, candidate and corrected ASERT harness executables, in order')
    parser.add_argument('--history', type=argparse.FileType('r'))
    parser.add_argument('--runner', help='emulator for the candidate and corrected binaries (reference runs natively)')
    verify_args = parser.parse_args()
    verify(verify_args.binaries, verify_args.history, verify_args.runner)
