#!/usr/bin/env python3
# Copyright (c) 2026-present The XBTC Core developers
# Distributed under the MIT software license, see the accompanying file COPYING.
"""Replay a pinned export on two disposable implementations, compare RPCs and rebuild."""
import argparse
import json
from pathlib import Path
import sys
import tempfile

from rehearsal import Node, wait

sys.path.append(str(Path(__file__).resolve().parents[2] / 'test/functional'))
from test_framework.blocktools import add_witness_commitment, create_block


def deployments(obj):
    return {key: (sf['active'], sf.get('bip9', {}).get('status'), sf.get('bip9', {}).get('status_next'))
            for key, sf in obj['deployments'].items()}


def stats(node, *height):
    return {k: v for k, v in node.call('gettxoutsetinfo', 'muhash', *height).items()
            if k in ('height', 'bestblock', 'muhash', 'total_amount', 'txouts')}


def run(args):
    out = Path(tempfile.mkdtemp(prefix='replay-', dir=args.workdir))
    print('Disposable replay', out, flush=True)
    ref = Node(args.reference, out / 'reference', 36550)
    core = Node(args.candidate, out / 'candidate', 36560)
    snap = args.snapshot.resolve()
    rows = [json.loads(row) for row in (snap / 'headers.jsonl').read_text().splitlines()]
    tip = json.loads((snap / 'snapshot.json').read_text())['bestblockhash']
    assert tip == rows[-1]['hash']
    try:
        for node in (ref, core):
            node.start(f'-loadblock={snap / "bootstrap.dat"}', '-txindex=1', '-coinstatsindex=1')
            wait(lambda: node.call('getbestblockhash') == tip)
            print(node.directory.name, stats(node), flush=True)
        expected = stats(ref)
        assert expected == stats(core)
        for node in (ref, core):
            wait(lambda: node.call('getindexinfo', 'coinstatsindex').get('coinstatsindex', {}).get('synced'))
        for height in (1, 2016, 4032, 10000):
            if height < len(rows):
                stat = stats(ref, height)
                assert stat == stats(core, height) and stat['bestblock'] == rows[height]['hash']
                print('Historical UTXO commitment', height, stat['muhash'], flush=True)
        tx_count = 0
        with (snap / 'bootstrap.dat').open('rb') as raw:
            for start in range(0, len(rows), 64):
                part = rows[start:start + 64]
                hashes = [r['hash'] for r in part]
                single = [[h] for h in hashes]
                assert core.batch('getblockhash', [[r['height']] for r in part]) == hashes
                assert core.batch('getblockheader', [[h, False] for h in hashes]) == [r['raw'] for r in part]
                for blockhex in core.batch('getblock', [[h, 0] for h in hashes]):
                    assert raw.read(4) == b'XBC!'
                    assert raw.read(int.from_bytes(raw.read(4), 'little')).hex() == blockhex
                core_blocks, ref_blocks = [n.batch('getblock', [[h, 2] for h in hashes]) for n in (core, ref)]
                for r, a, b in zip(part, core_blocks, ref_blocks, strict=True):
                    for key in ('hash','height','previousblockhash','bits','chainwork','merkleroot','time','mediantime','nTx'):
                        assert r.get(key) == a.get(key) == b.get(key), (a['height'], key)
                    txs = lambda block: [(tx['txid'], tx['hash']) for tx in block['tx']]
                    assert txs(a) == txs(b)
                    tx_count += len(a['tx'])
                a, b = [n.batch('getdeploymentinfo', single) for n in (core, ref)]
                for x,y in zip(a,b,strict=True):
                    assert x.get('blake2b') == y.get('blake2b')
                    assert deployments(x) == deployments(y), (x['height'],deployments(x),deployments(y))
            assert not raw.read(1)
        print(f'{len(rows)} blocks, {tx_count} transactions and deployment states matched', flush=True)
        for option in ([], ['-reindex'], ['-reindex-chainstate']):
            core.close()
            core.start('-txindex=1', *option)
            wait(lambda: core.call('getbestblockhash') == tip)
            assert core.call('verifychain', 4, 0)
            assert expected == stats(core)
            print(option or 'restart', 'verified', flush=True)
        # Compare actual mainnet pool templates on the offline copies. Only
        # proposal mode is used, which validates the block without requiring PoW.
        for n in (core, ref):
            n.close()
            n.start(p2p=True)
        core.call('addnode', f'127.0.0.1:{ref.port+1}', 'onetry')
        wait(lambda: any(p['version'] for p in core.call('getpeerinfo')))
        templates = [n.call('getblocktemplate', {'rules': ['segwit','blake2b']}) for n in (core, ref)]
        for field in ('version','previousblockhash','bits','target','mintime','height','sigoplimit','sizelimit',
                      'weightlimit','coinbasevalue','default_witness_commitment','vbrequired','noncerange','transactions'):
            assert templates[0][field] == templates[1][field], field
        a, b = [n.call('getmininginfo') for n in (core, ref)]
        for field in ('blocks', 'bits', 'difficulty', 'target', 'networkhashps', 'pooledtx', 'chain', 'next'):
            assert a[field] == b[field], field
        assert a['next']['bits'] == templates[0]['bits']
        assert templates[0]['vbavailable'] == templates[1]['vbavailable']
        for t in templates:
            assert t['height'] == len(rows) and t['previousblockhash'] == tip
            assert set(t['mutable']) == {'time', 'transactions', 'prevblock'}
            assert set(t['rules']) == {'csv','!segwit','!blake2b','reduced_data'}
            assert t['version'] & 0x80000000 and t['weightlimit'] == 800000
            block = create_block(tmpl=t)
            block.m_header_v2 = True
            block.m_height = t['height']
            block.m_txcount = len(block.vtx)
            block.vtx[0].vout[0].nValue = t['coinbasevalue']
            add_witness_commitment(block)
            for n in (ref, core):
                assert n.call('getblocktemplate', {'mode':'proposal','data':block.serialize().hex()}) is None
        print('Pinned mainnet templates and two-way proposal validation passed', flush=True)
    finally:
        core.close()
        ref.close()


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('candidate','reference','snapshot','workdir'):
        p.add_argument(name, type=Path)
    run(p.parse_args())
