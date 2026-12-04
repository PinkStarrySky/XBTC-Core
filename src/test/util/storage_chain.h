// Copyright (c) 2026-present The XBTC Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_TEST_UTIL_STORAGE_CHAIN_H
#define BITCOIN_TEST_UTIL_STORAGE_CHAIN_H

#include <test/util/setup_common.h>

#include <utility>

//! Short deterministic chain for tests that do not spend a mature coinbase.
struct StorageChainSetup : TestChain100Setup {
    explicit StorageChainSetup(TestOpts opts = {})
        : TestChain100Setup{ChainType::REGTEST, std::move(opts), 100} {}
};

#endif // BITCOIN_TEST_UTIL_STORAGE_CHAIN_H
