#!/usr/bin/env python3
# Copyright (c) 2026-present The XBTC Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Independent aserti3-2d calculator for the existing XBTC mainnet."""

import argparse
import json
from itertools import groupby

HALF_LIFE = 172800
GENESIS_TIME = 1790871200
POW_LIMIT = (1 << 240) - 1
ANCHOR = 0x0FFFF0 << (8 * (0x1E - 3))
WORD_MASK = (1 << 256) - 1
PRECISION = 1 << 16


def compact(target):
    size = (target.bit_length() + 7) // 8
    mantissa = target >> (8 * (size - 3)) if size > 3 else target << (8 * (3 - size))
    if mantissa & 0x800000:
        size += 1
        mantissa >>= 8
    return (size << 24) | mantissa


def exponents(deviation):
    exponent = abs(deviation) * PRECISION // HALF_LIFE
    return divmod(-exponent if deviation < 0 else exponent, PRECISION)


def both_bits(deviation):
    shift, x = exponents(deviation)
    factor = PRECISION + ((5127*x**3 + 971821376*x**2 + 195766423245049*x + 2**47) >> 48)
    product = ANCHOR * factor
    # For this anchor both tails are constant, avoiding enormous shifts.
    if shift >= 15:
        return (compact(POW_LIMIT),) * 2
    if shift <= -256:
        return (compact(1),) * 2
    scaled = product << shift if shift >= 0 else product >> -shift
    def bits(value):
        return compact(min(POW_LIMIT, max(1, value >> 16)))
    return bits(scaled & WORD_MASK), bits(scaled)


def divergence_ranges():
    # The unshifted mainnet product fits 253 bits. No left shift below
    # 3 can wrap; enumerate every integer second in the remaining region.
    seconds = range(3 * HALF_LIFE, 15 * HALF_LIFE)
    for differ, group in groupby(seconds, lambda d: len(set(both_bits(d))) == 2):
        if differ:
            first = last = next(group)
            for last in group:
                pass
            yield first, last


def compare_history(headers):
    """JSONL rows in height order, fields height, time, bits (hex), hash."""
    prev = None
    diff_count = 0
    for line in headers:
        row = json.loads(line)
        if prev is None:
            if (row['height'], row['time'], row['hash']) != (
                    0, GENESIS_TIME, '00000ff9aecbde095b1baaae5f725db579251deb1e83f30c1aa5c5afd0cd6815'):
                raise ValueError('Expected XBTC mainnet genesis')
        else:
            if row['height'] != prev['height'] + 1 or row['previousblockhash'] != prev['hash']:
                raise ValueError(f"Discontinuous history at height {row['height']}")
            deviation = prev['time'] - GENESIS_TIME - 600 * row['height']
            original, corrected = both_bits(deviation)
            if original != int(row['bits'], 16):
                raise ValueError(f"Incorrect nBits at height {row['height']}")
            diff_count += corrected != original
        prev = row
    if prev is None:
        raise ValueError('Empty history')
    next_d = prev['time'] - GENESIS_TIME - 600 * (prev['height'] + 1)
    return dict(height=prev['height'], tip=prev['hash'], divergent_blocks=diff_count,
                next_deviation=next_d, next_bits=[f'{b:08x}' for b in both_bits(next_d)])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--history', type=argparse.FileType('r'))
    parser.add_argument('--ranges', action='store_true')
    parser.add_argument('deviations', nargs='*', type=int)
    args = parser.parse_args()
    for deviation in args.deviations:
        original, corrected = both_bits(deviation)
        print(f'{deviation}\t{original:08x}\t{corrected:08x}')
    if args.ranges:
        for first, last in divergence_ranges():
            print(f'{first}..{last}')
    if args.history:
        print(json.dumps(compare_history(args.history), indent=2))
