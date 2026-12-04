# XBTC Core

XBTC Core is a full node and wallet for the existing Bitcoin Knots Cash network (XBTC). This development tree integrates XBTC v0.2.2-xbtc consensus into Bitcoin Core v32.1. The primary branch preserves the historical ASERT arithmetic.

## Native build

A C++20 compiler and CMake are required. The wallet uses SQLite, the GUI uses Qt, and pool notifications use ZeroMQ. See the upstream platform build notes in the doc directory for dependency and build options.

```sh
cmake -S . -B build -DWITH_ZMQ=ON -DBUILD_GUI=ON
cmake --build build --parallel
```

The daemon is `build/bin/xbtcd`. The client is `build/bin/xbtc-cli`. Use a fresh data directory. On Linux the default is `~/.xbtc` and the configuration file is `xbtc.conf`. Mainnet P2P and RPC ports are 8555 and 8556. XBTC uses the same address encodings as Bitcoin. Confirm the selected chain and genesis hash before using a wallet or pool backend.

## Review and test

The consensus and migration notes are in `doc/xbtc/`. The `contrib/xbtc/` directory contains independent digest and difficulty calculations and disposable node comparisons. The historical replay tool accepts a pinned export and reconstructs the chain in a new directory. Its private Linux network namespace contains only loopback.

The project retains Bitcoin Core's MIT license and the license notices on imported code.
