#!/usr/bin/env python3
# Copyright (c) 2026-present The XBTC Core developers
# Distributed under the MIT software license, see the accompanying file COPYING.
"""Export a pinned mainnet chain from the local reference RPC. Output files must be new."""
import argparse
import base64
import http.client
import json
from pathlib import Path
import struct
import time

GENESIS = '00000ff9aecbde095b1baaae5f725db579251deb1e83f30c1aa5c5afd0cd6815'


def export(credentials, dest):
    config = dict(line.split('=', 1) for line in credentials.read_text().splitlines() if '=' in line)
    auth = base64.b64encode((config['rpcuser'] + ':' + config['rpcpassword']).encode()).decode()
    conn = http.client.HTTPConnection('127.0.0.1', 8556, timeout=30)

    def batch(method, params):
        assert method in ('getblockchaininfo', 'getblockhash', 'getblock', 'getblockheader')
        body = [{'jsonrpc': '1.0', 'id': i, 'method': method, 'params': args} for i, args in enumerate(params)]
        conn.request('POST', '/', json.dumps(body), {'Authorization': 'Basic ' + auth, 'Content-Type': 'application/json'})
        response = conn.getresponse()
        rows = json.load(response)
        if response.status != 200 or any(row['error'] for row in rows):
            raise RuntimeError(f'{method} failed')
        return [row['result'] for row in sorted(rows, key=lambda row: row['id'])]

    info, = batch('getblockchaininfo', [[]])
    height, tip = info['blocks'], info['bestblockhash']
    if info['chain'] != 'main' or batch('getblockhash', [[0]]) != [GENESIS]:
        raise ValueError('unexpected network')
    print(f'Pinned height {height}, hash {tip}, pruned={info["pruned"]}', flush=True)
    prev = '00' * 32
    with (dest / 'headers.jsonl').open('x') as history, (dest / 'bootstrap.dat').open('xb') as bootstrap:
        for first in range(0, height + 1, 16):
            hashes = batch('getblockhash', [[h] for h in range(first, min(first + 16, height + 1))])
            headers = batch('getblockheader', [[h, True] for h in hashes])
            blocks = batch('getblock', [[h, 0] for h in hashes])
            for i, (h, fields, raw) in enumerate(zip(hashes, headers, blocks, strict=True)):
                block = bytes.fromhex(raw)
                header = block[:164 if block[3] & 128 else 80]
                if (header[4:36][::-1].hex() != prev or fields['hash'] != h or fields['height'] != first + i):
                    raise ValueError('chain discontinuity')
                fields['raw'] = header.hex()
                history.write(json.dumps(fields) + '\n')
                bootstrap.write(b'XBC!' + struct.pack('<I', len(block)) + block)
                prev = h
            history.flush()
            time.sleep(0.01)
    if prev != tip or batch('getblockhash', [[height]]) != [tip]:
        raise ValueError('snapshot reorganized')
    (dest / 'snapshot.json').write_text(json.dumps(info, indent=2) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('credentials', type=Path)
    parser.add_argument('dest', type=Path)
    args = parser.parse_args()
    export(args.credentials, args.dest)
