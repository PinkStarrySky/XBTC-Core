// Copyright (c) 2026-present The XBTC Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.
//
// Differential harness for ASERT.md. The reference release has an external
// ASERT function without a header declaration.
#include <chain.h>
#include <consensus/params.h>
#include <pow.h>

#include <cstdint>
#include <cstdio>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

#ifdef REFERENCE
unsigned int GetNextWorkRequiredASERT(const CBlockIndex*, const Consensus::Params&, const CBlockIndex*);
#endif

int main(int argc, char**)
{
#ifdef _WIN32
    if (_setmode(_fileno(stdout), _O_BINARY) == -1) return 1;
#endif
    Consensus::Params params{};
    params.nPowTargetSpacing = 600;
    params.powLimit = uint256{"0000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"};
    CBlockIndex genesis{};
    genesis.nBits = 0x1e0ffff0;
    genesis.nTime = 1790871200;
    CBlockIndex prev{};
    // With an argument, consume historical parent (height, time) pairs.
    // Otherwise sweep every integer second around the divergence intervals.
    for (int deviation = -172801; ; ++deviation) {
        if (argc > 1) {
            if (std::scanf("%d %u", &prev.nHeight, &prev.nTime) != 2) break;
        } else {
            if (deviation > 2592001) break;
            prev.nTime = genesis.nTime + 600 + deviation;
        }
#ifdef REFERENCE
        const uint32_t bits = GetNextWorkRequiredASERT(&prev, params, &genesis);
#else
        const uint32_t bits = GetNextWorkRequired(genesis, prev.nHeight, prev.nTime, prev.nBits, 0, params);
#endif
        const uint8_t bytes[]{uint8_t(bits), uint8_t(bits >> 8), uint8_t(bits >> 16), uint8_t(bits >> 24)};
        if (std::fwrite(bytes, 1, 4, stdout) != 4) return 1;
    }
}
