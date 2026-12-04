#!/usr/bin/env python3
# Copyright (c) 2026-present The XBTC Core developers
# Distributed under the MIT software license, see the accompanying file COPYING.
"""Probe copies of disposable reference databases and an RPC-backed-up descriptor wallet."""
import argparse
from pathlib import Path
import shutil
import tempfile

from rehearsal import Node, wait


def run(args):
    out = Path(tempfile.mkdtemp(prefix='migration-', dir=args.workdir))
    ref = Node(args.reference, out / 'ref', 37610, True)
    source = ref.directory / 'regtest'
    try:
        ref.start()
        ref.call('createwallet', 'migration')
        address = ref.call('getnewaddress', 'rehearsal', 'bech32')
        ref.call('generatetoaddress', 30, address)
        tip = ref.call('getbestblockhash')
        commitment = ref.call('gettxoutsetinfo', 'muhash')['muhash']
        backup = out / 'wallet.backup'
        ref.call('backupwallet', str(backup))
    finally:
        ref.close()
    for i, method in enumerate(('copy_state', 'reconstruct')):
        node = Node(args.candidate, out / method, 37620 + i, True)
        target = node.directory / 'regtest'
        target.mkdir()
        if method == 'copy_state':
            for folder in ('blocks', 'chainstate'):
                shutil.copytree(source / folder, target / folder)
            options = []
        else:
            blocks = target / 'blocks'
            blocks.mkdir()
            for f in (source / 'blocks').iterdir():
                if f.name == 'xor.dat' or (f.name.startswith('blk') and f.suffix == '.dat'):
                    shutil.copy(f, blocks)
            options = ['-reindex']
        try:
            node.start(*options)
            wait(lambda: node.call('getbestblockhash') == tip)
            assert node.call('gettxoutsetinfo','muhash')['muhash'] == commitment
            assert node.call('verifychain',4,0)
            node.call('restorewallet', 'recovered', str(backup))
            info = node.call('getaddressinfo',address)
            assert info['ismine'] and 'rehearsal' in info['labels']
            assert node.call('getbalances')['mine']['immature'] == 1500
            print(f'{method}: chain, MuHash, undo verification and SQLite descriptor restoration passed', flush=True)
        finally:
            node.close()


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('candidate','reference','workdir'):
        p.add_argument(name, type=Path)
    run(p.parse_args())
