#!/usr/bin/env python3
# Copyright (c) 2026-present The XBTC Core developers
# Distributed under the MIT software license, see the accompanying file COPYING.
"""Exercise the same activation, expiry and input-height boundaries in disposable nodes.

Run in a private loopback-only network namespace. Arguments are a new working
directory, the reference daemon and the candidate daemon. Each node validates the same
synthetic regtest chain. No P2P service or wallet is needed.
"""
import argparse
import base64
import contextlib
import hashlib
import http.client
import json
from pathlib import Path
import socket
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "test" / "functional"))
from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase
from test_framework.descriptors import descsum_create
from test_framework.key import ECKey, compute_xonly_pubkey, sign_schnorr
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, from_binary
from test_framework.psbt import PSBT, PSBT_IN_NON_WITNESS_UTXO, PSBT_IN_SIGHASH_TYPE
from test_framework.script import CScript, OP_1, OP_CHECKSIG, OP_2, OP_DROP, OP_ELSE, OP_ENDIF, OP_IF, OP_NOP, OP_RETURN, OP_TRUE, taproot_construct
from test_framework.script_util import PAY_TO_ANCHOR, script_to_p2sh_script, script_to_p2wsh_script
from test_framework.wallet_util import bytes_to_wif

GENESIS = int("68695de196859881d3687c6e78859c63bad530020a9555289418b43d9c799dd2", 16)
START = 1758009600
EXPIRY = START + 10_000
WS = CScript([OP_DROP, OP_TRUE])
WSH = script_to_p2wsh_script(WS)


def tap_case(script, depth=0, version=0xc0):
    leaves = [("test", script, version)]
    for _ in range(depth):
        leaves = [leaves, (None, CScript([OP_NOP]))]
    tap = taproot_construct(compute_xonly_pubkey((11).to_bytes(32, "big"))[0], leaves)
    proof = bytes([version | tap.negflag]) + tap.internal_pubkey + tap.leaves["test"].merklebranch
    return tap.scriptPubKey, [script, proof]


def signing_cases():
    key = ECKey()
    key.set((11).to_bytes(32, "big"), compressed=True)
    pk = key.get_pubkey().get_bytes()
    xpk = compute_xonly_pubkey(key.get_bytes())[0]
    script = CScript([pk, OP_CHECKSIG])
    leaf = CScript([xpk, OP_CHECKSIG])
    tap_spk, tap_stack = tap_case(leaf)
    return key, [(script_to_p2sh_script(script), script, []), (script_to_p2wsh_script(script), script, []),
                 (CScript([OP_1, xpk]), b"", []), (tap_spk, leaf, tap_stack)]


def signed_spend(coinbase, idx, version, extra=0):
    """External reconstruction of the tagged ALL|UNIFIED message for one input."""
    key, cases = signing_cases()
    spk, script, stack = cases[version]
    assert coinbase.vout[idx].scriptPubKey == spk
    tx = spend([(coinbase, idx, [], b"")])
    sha = lambda value: hashlib.sha256(value).digest()
    def tagged(tag, value):
        return sha(sha(tag) * 2 + value)
    def script_string(script):
        assert len(script) < 253
        return bytes([len(script)]) + script
    data = b"\x00\x21" + tx.version.to_bytes(4, "little") + tx.nLockTime.to_bytes(5, "little")
    data += sha(tx.vin[0].prevout.serialize()) + sha((coinbase.vout[idx].nValue + extra).to_bytes(8, "little"))
    data += sha(script_string(spk)) + sha(tx.vin[0].nSequence.to_bytes(4, "little")) + sha(tx.vout[0].serialize())
    data += bytes([version]) + bytes(4)
    data += script_string(script) if version < 2 else b"\x00"
    if version == 3:
        data += tagged(b"TapLeaf", b"\xc0" + script_string(script)) + b"\x00" + bytes.fromhex("ffffffff")
    message = tagged(b"UnifiedSighash", data)
    sig = (key.sign_ecdsa(message, rfc6979=True) if version < 2 else sign_schnorr(key.get_bytes(), message)) + b"\x21"
    if version == 0:
        tx.vin[0].scriptSig = CScript([sig, script])
    else:
        tx.wit.vtxinwit[0].scriptWitness.stack = [sig, script] if version == 1 else [sig] + stack
    return tx


def make_block(prev, height, timestamp, txs=(), outputs=(), weight=None):
    cb = create_coinbase(height=height, script_pubkey=WSH)
    cb.vout.extend(CTxOut(0, output) for output in outputs)
    b = create_block(prev, cb, ntime=timestamp, txlist=txs)
    if height >= 2:
        b.m_header_v2 = True
        b.m_height = height
        b.m_txcount = len(b.vtx)
    if txs:
        add_witness_commitment(b)
    if weight:
        # Fixed scripts make the CompactSize output count three bytes.
        chunk = bytes([OP_RETURN]) + bytes(82)
        chunks = (weight // 4 - len(b.serialize()) - 100) // 92
        cb.vout.extend(CTxOut(0, chunk) for _ in range(chunks))
        remaining = (weight - b.get_weight()) // 4
        while remaining > 92:
            take = min(92, remaining - 9)
            cb.vout.append(CTxOut(0, chunk[:take - 9]))
            remaining -= take
        cb.vout.append(CTxOut(0, chunk[:remaining - 9]))
        assert b.get_weight() == weight
    b.hashMerkleRoot = b.calc_merkle_root()
    b.solve()
    return b


def spend(entries, output=bytes([OP_TRUE])):
    tx = CTransaction()
    for coinbase, n, stack, script_sig in entries:
        tx.vin.append(CTxIn(COutPoint(coinbase.txid_int, n), script_sig))
        witness = CTxInWitness()
        witness.scriptWitness.stack = stack
        tx.wit.vtxinwit.append(witness)
    tx.vout.append(CTxOut(0, output))
    return tx


@contextlib.contextmanager
def regtest(binary, root, blocks, port):
    root.mkdir()
    with (root / "console.log").open("ab") as log:
        proc = subprocess.Popen([binary, "-regtest", f"-datadir={root}", "-server", "-disablewallet",
            "-testactivationheight=blake2b@2", f"-rdtsexpiry={EXPIRY}", "-blake2b_headline=",
            f"-mocktime={EXPIRY+600}", "-assumevalid=0",
            "-listen=0", "-connect=0", "-networkactive=0", "-discover=0", "-dns=0",
            "-dnsseed=0", "-fixedseeds=0", "-listenonion=0", "-i2pacceptincoming=0",
            "-natpmp=0", "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1", f"-rpcport={port}"],
            stdout=log, stderr=log)
        try:
            def request(body):
                cookie = (root / "regtest" / ".cookie").read_bytes().strip()
                headers = {"Authorization": "Basic " + base64.b64encode(cookie).decode(), "Content-Type": "application/json"}
                with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=30)) as conn:
                    conn.request("POST", "/", json.dumps(body), headers)
                    response = json.load(conn.getresponse())
                return response
            def rpc(method, *args):
                response = request({"method": method, "params": args, "id": 1})
                if response["error"]:
                    raise ValueError(response["error"])
                return response["result"]
            until = time.monotonic() + 120
            while time.monotonic() < until:
                if proc.poll() is not None:
                    raise RuntimeError(f"Node exited, see {root}/console.log")
                try:
                    if rpc("getblockcount") == 0:
                        break
                except (OSError, ValueError):
                    pass
                time.sleep(0.1)
            else:
                raise TimeoutError(f"Block import failed, see {root}/console.log")
            assert rpc("getnetworkinfo")["networkactive"] is False
            assert rpc("getconnectioncount") == 0
            for first in range(0, len(blocks), 64):
                results = request([{"method": "submitblock", "id": first + i, "params": [block]}
                                   for i, block in enumerate(blocks[first:first+64])])
                assert isinstance(results, list) and all(row["result"] is None and not row["error"] for row in results), (first, results[:2])
            yield rpc
        finally:
            proc.terminate()
            proc.wait(timeout=45)


def run(rpc, warm_tip, old, new, cases, strict_post_expiry):
    assert rpc("getbestblockhash") == warm_tip.hash_hex
    tip, height = warm_tip.hash_int, 4319
    tests = []
    def submit(b):
        nonlocal tip, height
        assert rpc("submitblock", b.serialize().hex()) is None
        assert rpc("getbestblockhash") == b.hash_hex
        tip, height = b.hash_int, height + 1
    def check(label, accepted, txs=(), outputs=(), weight=None):
        b = make_block(tip, height+1, START+height+1 if height < 4323 else EXPIRY+100, txs, outputs, weight)
        result = rpc("getblocktemplate", {"mode": "proposal", "data": b.serialize().hex()})
        assert (result is None) == accepted, (label, accepted, result)
        tests.append(label)
    def tx(cb, n, stack, sig=b""):
        return spend([(cb, n, stack, sig)])
    def active():
        return rpc("getdeploymentinfo")["deployments"]["reduced_data"]["active"]

    def check_template(expected_rdts):
        t = rpc("getblocktemplate", {"rules": ["segwit", "blake2b"]})
        assert t["previousblockhash"] == f"{tip:064x}" and t["height"] == height + 1
        assert ("reduced_data" in t["rules"]) == expected_rdts
        assert t["weightlimit"] == (800000 if expected_rdts else 4000000)
        assert not t["transactions"]
        assert t["version"] & (1 << 31)
        coinbase = create_coinbase(height=t["height"], script_pubkey=WSH)
        assert coinbase.vout[0].nValue == t["coinbasevalue"]
        block = create_block(coinbase=coinbase, tmpl=t, version=t["version"] & 0x7fffffff)
        block.m_header_v2 = True
        block.m_height = t["height"]
        block.m_txcount = len(block.vtx)
        add_witness_commitment(block)
        assert block.vtx[0].vout[-1].scriptPubKey.hex() == t["default_witness_commitment"]
        block.solve()
        assert rpc("getblocktemplate", {"mode": "proposal", "data": block.serialize().hex()}) is None

    assert active()
    check("coinbase age 4319", False, [tx(old, 0, [bytes(300), WS])])
    submit(make_block(tip, height+1, START+height+1))
    check("coinbase age 4320 and pre-fork push", True, [tx(old, 0, [bytes(300), WS])])
    submit(make_block(tip, height+1, START+height+1))
    check("mixed input grandfathering", True, [spend([(old,0,[bytes(300),WS],b""),(new,0,[bytes(256),WS],b"")])])
    check("strict second input", False, [spend([(old,0,[bytes(300),WS],b""),(new,0,[bytes(257),WS],b"")])])
    check("34-byte scriptPubKey", True, outputs=[bytes(34)])
    check("35-byte coinbase output", False, outputs=[bytes(35)])
    check("35-byte ordinary output", False, [spend([(old,0,[b"",WS],b"")], bytes(35))])
    check("83-byte OP_RETURN", True, outputs=[bytes([OP_RETURN])+bytes(82)])
    check("84-byte OP_RETURN", False, outputs=[bytes([OP_RETURN])+bytes(83)])
    check("800000 weight", True, weight=800000)
    check("800004 weight", False, weight=800004)
    for i, (name, _, stack, sig, allowed) in enumerate(cases, 1):
        check("active " + name, allowed, [tx(new, i, stack, sig)])

    for v, name in enumerate(("base", "witness v0", "Taproot", "Tapscript")):
        idx = 1 + len(cases) + v
        check("unified " + name, True, [signed_spend(new, idx, v)])
        check("unified rejects changed amount " + name, False, [signed_spend(new, idx, v, extra=1)])

    for i in range(6):
        if i == 5:
            check_template(True)
        submit(make_block(tip, height + 1, EXPIRY + i))
    assert rpc("getblockheader", f"{tip:064x}")["mediantime"] == EXPIRY
    assert not active()
    check_template(False)
    check("expired large block", True, weight=800004)
    check("expired large output", True, outputs=[bytes(35)])
    for i, (name, _, stack, sig, _) in enumerate(cases, 1):
        check("expired " + name, True, [tx(new, i, stack, sig)])
    large_data = CScript([OP_RETURN, bytes(81)])
    relay_tx = spend([(old, 0, [bytes(1), WS], b"")], large_data)
    relay_tx.vout.append(CTxOut(old.vout[0].nValue - 10000, WSH))
    relay_result = rpc("testmempoolaccept", [relay_tx.serialize().hex()])[0]
    assert relay_result["allowed"] == (not strict_post_expiry), relay_result
    if not strict_post_expiry:
        rpc("sendrawtransaction", relay_tx.serialize().hex())
        assert relay_tx.txid_hex in rpc("getrawmempool")
    expired = tip
    rpc("invalidateblock", f"{expired:064x}")
    tip = int(rpc("getbestblockhash"), 16)
    height -= 1
    assert active() and not rpc("getrawmempool")
    check_template(True)
    check("reorg reactivates weight", False, weight=800004)
    check("reorg reactivates output", False, outputs=[bytes(35)])
    rpc("reconsiderblock", f"{expired:064x}")
    assert int(rpc("getbestblockhash"),16) == expired and not active()
    assert rpc("verifychain", 4, 20)
    return tests


def exchange_psbts(reference, candidate, coinbase, witness_v0_index):
    key, _ = signing_cases()
    descriptor = descsum_create(f"wsh(pk({bytes_to_wif(key.get_bytes())}))")
    unsigned = spend([(coinbase, witness_v0_index, [], b"")])
    raw = unsigned.serialize_without_witness().hex()
    psbt = PSBT.from_base64(candidate("converttopsbt", raw))
    assert psbt.version == 0
    assert PSBT.from_base64(candidate("converttopsbt", raw, False, False, 2)).version == 2
    psbt.i[0].map[PSBT_IN_NON_WITNESS_UTXO] = coinbase.serialize()
    for signer, finalizer, hash_type, expected in (
        (reference, candidate, None, 0x21),
        (candidate, reference, None, 0x21),
        (candidate, reference, "ALL", 0x01),
        (candidate, candidate, "ALL", 0x01),
    ):
        partial = signer("descriptorprocesspsbt", psbt.to_base64(), [descriptor], hash_type, False, False)["psbt"]
        if expected == 0x21:
            assert PSBT.from_base64(partial).i[0].map[PSBT_IN_SIGHASH_TYPE] == expected.to_bytes(4, "little")
        signed = finalizer("finalizepsbt", partial)
        assert signed["complete"]
        tx = from_binary(CTransaction, bytes.fromhex(signed["hex"]))
        assert tx.wit.vtxinwit[0].scriptWitness.stack[0][-1] == expected
        header = candidate("getblockheader", candidate("getbestblockhash"))
        block = make_block(int(header["hash"], 16), header["height"] + 1, header["time"] + 1, [tx])
        for node in (reference, candidate):
            assert node("getblocktemplate", {"mode": "proposal", "data": block.serialize().hex()}) is None
    print("Both implementations finalized each other's Unified PSBTs; reference finalized candidate's explicit legacy signature", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('work_dir', type=Path)
    parser.add_argument('reference', type=Path)
    parser.add_argument('candidate', type=Path)
    args = parser.parse_args()
    root = args.work_dir.resolve()
    assert {name for _, name in socket.if_nameindex()} == {"lo"}, "use a private loopback-only namespace"
    root.mkdir()
    redeem = CScript([bytes(250), OP_DROP, bytes(32), OP_DROP, OP_DROP, OP_TRUE])
    cases = [
        ("P2SH long redeem script", script_to_p2sh_script(redeem), [], CScript([bytes(256), redeem]), True),
        ("P2SH long argument", script_to_p2sh_script(redeem), [], CScript([bytes(257), redeem]), False),
        ("unknown witness", CScript([OP_2, b"x" * 32]), [], b"", False),
        ("P2A empty witness", PAY_TO_ANCHOR, [], b"", True),
        ("P2A nonempty witness", PAY_TO_ANCHOR, [b"x"], b"", False),
    ]
    for name, script, depth, version, annex, allowed in [
        ("control depth 7", CScript([OP_TRUE]), 7, 0xc0, [], True),
        ("control depth 8", CScript([OP_TRUE]), 8, 0xc0, [], False),
        ("annex", CScript([OP_TRUE]), 0, 0xc0, [b"\x50test"], False),
        ("future leaf", CScript([OP_TRUE]), 0, 0xc2, [], False),
        ("OP_SUCCESS", b"\x50", 0, 0xc0, [], False),
        ("OP_IF", CScript([OP_TRUE,OP_IF,OP_TRUE,OP_ELSE,OP_1,OP_ENDIF]), 0, 0xc0, [], False),
    ]:
        spk, witness = tap_case(script, depth, version)
        cases.append((name, spk, witness + annex, b"", allowed))
    prev = GENESIS
    blocks = []
    for h in range(1,4320):
        outputs = [c[1] for c in cases] + [c[0] for c in signing_cases()[1]] if h == 2 else ()
        b = make_block(prev,h,START+h,outputs=outputs)
        blocks.append(b.serialize().hex())
        prev = b.hash_int
        if h == 1: old = b.vtx[0]
        if h == 2: new = b.vtx[0]
    with contextlib.ExitStack() as stack:
        nodes = []
        for i, executable in enumerate((args.reference, args.candidate)):
            rpc = stack.enter_context(regtest(executable.resolve(), root / f"node-{i}", blocks, 44381+i))
            tests = run(rpc, b, old, new, cases, strict_post_expiry=(i == 0))
            print(executable.name, len(tests), "proposal cases, three rebuilt GBTs, expiry, reorg and verifychain passed", flush=True)
            nodes.append(rpc)
        exchange_psbts(*nodes, new, 2 + len(cases))


if __name__ == "__main__":
    main()
