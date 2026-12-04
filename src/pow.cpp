// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Copyright (c) 2026-present The XBTC Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pow.h>

#include <arith_uint256.h>
#include <chain.h>
#include <primitives/block.h>
#include <uint256.h>
#include <util/check.h>

#include <algorithm>

// aserti3-2d, adapted from Bitcoin Knots Cash v0.2.2-xbtc (Friotaioch/BCHN).
// Both block acceptance and bounded-memory header pre-sync use this calculation.
uint32_t GetNextWorkRequired(const CBlockIndex& genesis, int prev_height, uint32_t prev_time,
                             uint32_t prev_bits, uint32_t candidate_time, const Consensus::Params& params)
{
    if (params.fPowNoRetargeting) return prev_bits;

    const arith_uint256 limit = UintToArith256(params.powLimit);
    if (params.fPowAllowMinDifficultyBlocks &&
        int64_t{candidate_time} > int64_t{prev_time} + 2 * params.nPowTargetSpacing) {
        return limit.GetCompact();
    }

    // Genesis time (not its notional parent's time) is the schedule origin.
    const int64_t ideal_time = genesis.GetBlockTime() + (int64_t{prev_height} + 1) * params.nPowTargetSpacing;
    const int64_t exponent = (int64_t{prev_time} - ideal_time) * 65536 / params.nASERTHalfLife;
    const int64_t shifts = exponent >> 16;
    const uint64_t frac = exponent - shifts * 65536;
    const uint32_t factor = 65536 + ((195766423245049ULL * frac +
                                     971821376ULL * frac * frac +
                                     5127ULL * frac * frac * frac + (1ULL << 47)) >> 48);

    // The compact target has at most 23 significant bits. Multiplying its
    // mantissa by the 17-bit factor fits in uint64_t. Account for all powers
    // of two in one shift, checking the limit before a left shift.
    const int size = genesis.nBits >> 24;
    uint64_t mantissa = genesis.nBits & 0x007fffffU;
    if (size < 3) mantissa >>= 8 * (3 - size);
    const uint64_t product = mantissa * factor;
    const int64_t shift = shifts - 16 + 8 * std::max(0, size - 3);
    arith_uint256 next{product};
    if (shift < 0) {
        next = shift <= -64 ? 0 : product >> static_cast<unsigned>(-shift);
    } else {
        if (shift >= 256 || next > (limit >> static_cast<int>(shift))) return limit.GetCompact();
        next <<= static_cast<unsigned>(shift);
    }
    return std::clamp(next, arith_uint256{1}, limit).GetCompact();
}

unsigned int GetNextWorkRequired(const CBlockIndex* prev, const CBlockHeader* candidate, const Consensus::Params& params)
{
    assert(prev);
    if (params.fPowNoRetargeting) return prev->nBits;
    assert(candidate || !params.fPowAllowMinDifficultyBlocks);
    const auto* genesis{Assert(prev->GetAncestor(0))};
    return GetNextWorkRequired(*genesis, prev->nHeight, prev->nTime, prev->nBits, candidate ? candidate->nTime : 0, params);
}

// Bypasses the actual proof of work check during fuzz testing with a simplified validation checking whether
// the most significant bit of the last byte of the hash is set.
bool CheckProofOfWork(uint256 hash, unsigned int nBits, const Consensus::Params& params)
{
    if (EnableFuzzDeterminism()) return (hash.data()[31] & 0x80) == 0;
    return CheckProofOfWorkImpl(hash, nBits, params);
}

std::optional<arith_uint256> DeriveTarget(unsigned int nBits, const uint256 pow_limit)
{
    bool fNegative;
    bool fOverflow;
    arith_uint256 bnTarget;

    bnTarget.SetCompact(nBits, &fNegative, &fOverflow);

    // Check range
    if (fNegative || bnTarget == 0 || fOverflow || bnTarget > UintToArith256(pow_limit))
        return {};

    return bnTarget;
}

bool CheckProofOfWorkImpl(uint256 hash, unsigned int nBits, const Consensus::Params& params)
{
    auto bnTarget{DeriveTarget(nBits, params.powLimit)};
    if (!bnTarget) return false;

    // Check proof of work matches claimed amount
    if (UintToArith256(hash) > bnTarget)
        return false;

    return true;
}
