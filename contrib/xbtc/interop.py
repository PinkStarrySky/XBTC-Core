#!/usr/bin/env python3
# Copyright (c) 2026-present The XBTC Core developers
# Distributed under the MIT software license, see the accompanying file COPYING.
"""Cross-node regtest of GBT, PoW, P2P, maturity, wallet, reorgs and mining notifications."""
import argparse
import ctypes
from ctypes.util import find_library
from pathlib import Path
import sys
import tempfile
import time

from rehearsal import Node, RPCError, wait

sys.path.append(str(Path(__file__).resolve().parents[2] / 'test/functional'))
from test_framework.blocktools import add_witness_commitment, create_block
from test_framework.messages import CBlock, CBlockHeader, from_hex


class Subscriber:
    """Small libzmq subscriber for environments without a Python binding."""
    def __init__(self, address):
        self.lib = ctypes.CDLL(find_library('zmq'))
        pointer, integer, size = ctypes.c_void_p, ctypes.c_int, ctypes.c_size_t
        signatures = {'zmq_ctx_new': (pointer, []), 'zmq_socket': (pointer, [pointer, integer]),
                      'zmq_connect': (integer, [pointer, ctypes.c_char_p]),
                      'zmq_setsockopt': (integer, [pointer, integer, pointer, size]),
                      'zmq_recv': (integer, [pointer, pointer, size, integer]),
                      'zmq_close': (integer, [pointer]), 'zmq_ctx_term': (integer,[pointer])}
        for name, (result, args) in signatures.items():
            fn = getattr(self.lib, name)
            fn.restype, fn.argtypes = result, args
        self.ctx = self.lib.zmq_ctx_new()
        self.sock = self.lib.zmq_socket(self.ctx, 2)  # ZMQ_SUB
        assert self.lib.zmq_setsockopt(self.sock, 6, b'', 0) == 0  # SUBSCRIBE
        timeout = ctypes.c_int(15000)
        assert self.lib.zmq_setsockopt(self.sock, 27, ctypes.byref(timeout), 4) == 0  # RCVTIMEO
        assert self.lib.zmq_connect(self.sock, address.encode()) == 0

    def recv(self):
        def frame():
            buf = ctypes.create_string_buffer(4_000_000)
            n = self.lib.zmq_recv(self.sock, buf, len(buf), 0)
            if n < 0:
                raise TimeoutError('missing ZMQ notification')
            assert n <= len(buf)
            return buf.raw[:n]
        topic, payload, sequence = frame(), frame(), frame()
        assert len(sequence) == 4
        return topic.decode(), payload.hex()

    def close(self):
        self.lib.zmq_close(self.sock)
        self.lib.zmq_ctx_term(self.ctx)


def link(left, right):
    left.call('addnode', f'127.0.0.1:{right.port + 1}', 'onetry')
    wait(lambda: any(p['addr'] == f'127.0.0.1:{right.port+1}' and p['version'] for p in left.call('getpeerinfo')))


def run(args):
    out = Path(tempfile.mkdtemp(prefix='interop-', dir=args.workdir))
    print('Disposable interop', out, flush=True)
    nodes = [Node(exe, out / str(i), 36720 + i * 10, True) for i, exe in enumerate([args.candidate, args.reference, args.candidate])]
    core, ref, follower = nodes
    address = 'tcp://127.0.0.1:36799'
    sub = None
    def sync():
        wait(lambda: len({n.call('getbestblockhash') for n in nodes}) == 1)
    try:
        for i,n in enumerate(nodes):
            zmq = [f'-zmqpub{topic}={address}' for topic in ('hashblock','rawblock','hashtx','rawtx')] if i == 0 else []
            n.start(*zmq, p2p=True)
        for n in nodes[:2]:
            n.call('createwallet', 'disposable')
        dest, other = [n.call('getnewaddress', '', 'bech32') for n in nodes[:2]]
        for producer,consumer,payout in [(core,ref,dest),(ref,core,other)]:
            try:
                producer.call('getblocktemplate', {'rules':['segwit']})
            except RPCError as e:
                assert 'blake2b' in str(e), e
            else:
                raise AssertionError('missing capability accepted')
            t = producer.call('getblocktemplate', {'rules':['segwit','blake2b']})
            assert {'!blake2b','!segwit','reduced_data'} <= set(t['rules'])
            assert t['version'] & 0x80000000 and t['weightlimit'] == 800000
            assert t['bits'] == '207fffff' and t['noncerange'] == '00000000ffffffff'
            assert t['target'].startswith('7fffff') and t['mintime'] <= t['curtime']
            assert t['transactions'] == [] and t['coinbasevalue'] == 5000000000
            assert 'default_witness_commitment' in t
            h, = producer.call('generatetoaddress', 1, payout)
            raw = producer.call('getblock',h,0)
            assert consumer.call('submitheader',raw[:328]) is None
            assert consumer.call('submitblock',raw) is None
            assert consumer.call('getbestblockhash') == h
            assert consumer.call('getblockheader',h,False) == raw[:328]
        print('Two-way mined block and header submission passed', flush=True)
        source = core.call('getblock',core.call('getblockhash',1),1)['tx'][0]
        link(ref,core)
        link(follower,core)
        sync()
        core.call('generatetoaddress', 146, other)
        sync()
        for height, reward in ((149, 5000000000), (150, 2500000000), (151, 2500000000)):
            assert core.call('getblockcount') + 1 == height
            raw = core.call('generateblock', other, [], False)['hex']
            block = from_hex(CBlock(), raw)
            assert block.vtx[0].vout[0].nValue == reward
            for node in (ref, core):
                assert node.call('getblocktemplate', {'mode':'proposal', 'data':raw}) is None
            block.vtx[0].vout[0].nValue += 1
            block.hashMerkleRoot = block.calc_merkle_root()
            for node in (ref, core):
                assert node.call('getblocktemplate', {'mode':'proposal', 'data':block.serialize().hex()}) == 'bad-cb-amount'
            assert core.call('submitblock', raw) is None
            sync()
        print('Both implementations enforce the exact subsidy before, at and after halving', flush=True)
        core.call('generatetoaddress', 4319 - core.call('getblockcount'), other)
        sync()
        assert core.call('getblockcount') == 4319
        raw = core.call('createrawtransaction',[{'txid':source,'vout':0}],{other:49.9999})
        signed = core.call('signrawtransactionwithwallet',raw)
        assert signed['complete']
        for n in (core,ref):
            result, = n.call('testmempoolaccept',[signed['hex']])
            assert not result['allowed'] and 'premature' in str(result), result
        core.call('generatetoaddress',1,other)
        sync()
        for n in (core,ref):
            assert n.call('testmempoolaccept',[signed['hex']])[0]['allowed']
        sub = Subscriber(address)
        time.sleep(0.5)
        txid = ref.call('sendrawtransaction',signed['hex'])
        wait(lambda: txid in core.call('getrawmempool'))
        mined = core.call('generateblock',dest,[txid])
        sync()
        h = mined['hash']
        expected = {'hashblock':h,'rawblock':core.call('getblock',h,0),'hashtx':txid,'rawtx':signed['hex']}
        seen = set()
        while len(seen) < len(expected):
            topic,payload = sub.recv()
            if payload == expected.get(topic):
                seen.add(topic)
        assert core.call('gettransaction',txid)['confirmations'] == 1
        print('Maturity 4319/4320, wallet spend, transaction relay, generateblock and four ZMQ topics passed', flush=True)
        peers = core.call('getpeerinfo')
        assert any(p['bytesrecv_per_msg'].get('sendcmpct',0) for p in peers)
        assert any(p['bytessent_per_msg'].get('cmpctblock',0) or p['bytesrecv_per_msg'].get('cmpctblock',0) for p in peers)
        ref.call('setnetworkactive',False)
        wait(lambda: not ref.call('getpeerinfo'))
        losing, = core.call('generatetoaddress',1,dest)
        winners = ref.call('generatetoaddress',2,other)
        ref.call('setnetworkactive',True)
        link(ref,core)
        sync()
        assert core.call('getbestblockhash') == winners[-1]
        assert core.call('getblockheader',losing)['confirmations'] == -1
        follower.close()
        follower.start(p2p=True)
        link(follower,ref)
        sync()
        print('Compact block exchange, competing branches and reconnection passed', flush=True)
        for node in nodes:
            node.call('setnetworkactive', False)
        for producer, consumer in ((core, ref), (ref, core)):
            tmpl = producer.call('getblocktemplate', {'rules': ['segwit', 'blake2b']})
            block = create_block(tmpl=tmpl, txlist=[row['data'] for row in tmpl['transactions']])
            block.vtx[0].vout[0].nValue = tmpl['coinbasevalue']
            add_witness_commitment(block)
            assert block.vtx[0].vout[-1].scriptPubKey.hex() == tmpl['default_witness_commitment']
            block.m_header_v2 = bool(tmpl['version'] >> 31)
            block.m_height = tmpl['height']
            block.m_txcount = len(block.vtx)
            block.m_flags = 7
            block.m_time_offset = 31
            block.m_extranonce = 123456789
            block.m_nonce3 = 98765
            block.solve()
            assert block.hash_int <= int(tmpl['target'], 16)
            raw = block.serialize().hex()
            for node in (consumer, producer):
                assert node.call('getblocktemplate', {'mode':'proposal', 'data':raw}) is None
                node.call('submitheader', CBlockHeader(block).serialize().hex())
                assert node.call('submitblock', raw) is None
                assert node.call('getbestblockhash') == block.hash_hex
        print('External pools constructed and solved a template from each implementation', flush=True)
    finally:
        if sub: sub.close()
        for n in reversed(nodes): n.close()


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('candidate','reference','workdir'):
        p.add_argument(name, type=Path)
    run(p.parse_args())
