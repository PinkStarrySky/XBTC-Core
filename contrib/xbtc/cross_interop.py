#!/usr/bin/env python3
# Copyright (c) 2026-present The XBTC Core developers
# Distributed under the MIT software license, see the accompanying file COPYING.
"""Mine and relay regtest blocks between the native and emulated XBTC Core executables."""
import argparse
import json
import os
from pathlib import Path
import shlex
import tempfile

from interop import link
from rehearsal import Node, verify_namespace, wait
from replay import stats


def run(args):
    verify_namespace()
    if os.getuid() == 0:
        raise RuntimeError("Run as a non-root user")
    out = Path(tempfile.mkdtemp(prefix="cross-interop-", dir=args.workdir)).resolve()
    print(f"Disposable nodes in {out}", flush=True)

    # The existing Node helper creates new on-disk directories, starts explicitly
    # configured peers, and reads only the cookie associated with its own child.
    wrapper = out / "emulated"
    binary = shlex.quote(str(args.cross.resolve(strict=True)))
    if args.cross.suffix.lower() == ".exe":
        prefix = os.environ.get("WINEPREFIX")
        if not prefix or not Path(prefix).is_absolute():
            raise RuntimeError("Set WINEPREFIX to a dedicated absolute path")
        # Translate test paths for Win32. Z: is Wine's POSIX root.
        wrapper.write_text("#!/usr/bin/env bash\nset -eu\n"
                           'args=()\n'
                           'for arg in "$@"; do case "$arg" in\n'
                           ' -datadir=/*|-loadblock=/*) arg="${arg%%=*}=Z:${arg#*=}" ;;\n'
                           'esac; args+=("$arg"); done\n'
                           f'exec /usr/lib/wine/wine64 {binary} "${{args[@]}}"\n')
    else:
        wrapper.write_text(f'#!/usr/bin/env bash\nexec qemu-aarch64 -L /usr/aarch64-linux-gnu {binary} "$@"\n')
    wrapper.chmod(0o700)

    native = Node(args.native, out / "native", 38700, regtest=True)
    cross = Node(wrapper, out / "cross", 38710, regtest=True)
    try:
        native.start(p2p=True)
        cross.start(p2p=True)
        link(cross, native)
        payout = "bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq3xueyj"
        for producer, consumer in ((native, cross), (cross, native)):
            blocks = producer.call("generatetoaddress", 12, payout)
            wait(lambda: consumer.call("getbestblockhash") == blocks[-1])
            for blockhash in blocks:
                raw = producer.call("getblockheader", blockhash, False)
                assert len(raw) == 328 and consumer.call("getblockheader", blockhash, False) == raw
                assert consumer.call("getblock", blockhash, 0) == producer.call("getblock", blockhash, 0)
        tip = native.call("getbestblockhash")
        assert native.call("getblockcount") == cross.call("getblockcount") == 24
        assert native.call("gettxoutsetinfo", "muhash")["muhash"] == cross.call("gettxoutsetinfo", "muhash")["muhash"]
        cross.call("stop")
        cross.process.wait(timeout=120)
        cross.close()
        cross.start(p2p=True)
        assert cross.call("getbestblockhash") == tip
        print(f"Bidirectional relay, 24 blocks, MuHash and cross-node restart passed at {tip}", flush=True)
    finally:
        cross.close()
        native.close()

    if args.snapshot:
        snapshot = args.snapshot.resolve(strict=True)
        pinned = json.loads((snapshot / "snapshot.json").read_text())
        results = []
        for i, binary_path in enumerate((args.native, wrapper)):
            historical = Node(binary_path, out / f"mainnet-{i}", 38720 + i)
            try:
                historical.start(f"-loadblock={snapshot / 'bootstrap.dat'}")
                wait(lambda: historical.call("getbestblockhash") == pinned["bestblockhash"], timeout=1800)
                assert historical.call("getblockcount") == pinned["blocks"]
                results.append(stats(historical))
            finally:
                historical.close()
        assert results[0] == results[1]
        print("Independent mainnet replay and UTXO equality", results[1], flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("cross", type=Path)
    parser.add_argument("workdir", type=Path)
    parser.add_argument("--snapshot", type=Path)
    run(parser.parse_args())
