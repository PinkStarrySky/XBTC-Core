// Copyright (c) 2015-present The Bitcoin Core developers
// Copyright (c) 2026-present The XBTC Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <chainparams.h>
#include <pow.h>
#include <test/util/random.h>
#include <test/util/common.h>
#include <test/util/setup_common.h>
#include <util/chaintype.h>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(pow_tests, BasicTestingSetup)

// Independent arbitrary-precision oracle: contrib/xbtc/asert.py.
BOOST_AUTO_TEST_CASE(asert_schedule)
{
    const auto chain = CChainParams::Main();
    const CBlockIndex genesis{chain->GenesisBlock()};
    const auto& params{chain->GetConsensus()};
    const std::pair<int, uint32_t> vectors[] = {
        {-99999999, 0x01010000}, {-172800, 0x1e07fff8}, {-172799, 0x1e07ffff},
        {-600, 0x1e0ff628}, {-3, 0x1e0fffe8}, {-2, 0x1e0ffff0},
        {0, 0x1e0ffff0}, {2, 0x1e0ffff0}, {3, 0x1e0fffff},
        {172799, 0x1e1fffd0}, {172800, 0x1e1fffe0}, {691199, 0x1f00fffe},
        {691207, 0x1f00ffff}, {691208, 0x1d00fffe}, {2591999, 0x1f00f400},
        {2592000, 0x1f00ffff},
    };
    for (const auto& [deviation, expected] : vectors) {
        const uint32_t prev_time = genesis.GetBlockTime() + params.nPowTargetSpacing + deviation;
        BOOST_CHECK_EQUAL(GetNextWorkRequired(genesis, 0, prev_time, genesis.nBits, 0, params), expected);
    }
    const CBlockHeader candidate{};
    BOOST_CHECK_EQUAL(GetNextWorkRequired(&genesis, &candidate, params), 0x1e0ff628U);
}

BOOST_AUTO_TEST_CASE(asert_network_exceptions)
{
    const auto chain = CChainParams::Main();
    const CBlockIndex genesis{chain->GenesisBlock()};
    auto params{chain->GetConsensus()};
    params.fPowAllowMinDifficultyBlocks = true;
    const int height = 2015;
    const uint32_t time = genesis.nTime + (height + 1) * params.nPowTargetSpacing;
    BOOST_CHECK_EQUAL(GetNextWorkRequired(genesis, height, time, 0, time + 1200, params), genesis.nBits);
    BOOST_CHECK_EQUAL(GetNextWorkRequired(genesis, height, time, 0, time + 1201, params), 0x1f00ffffU);
    params.fPowNoRetargeting = true;
    BOOST_CHECK_EQUAL(GetNextWorkRequired(genesis, height, time, genesis.nBits, time + 1201, params), genesis.nBits);
}

BOOST_AUTO_TEST_CASE(CheckProofOfWork_test_negative_target)
{
    const auto consensus = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    uint256 hash;
    unsigned int nBits;
    nBits = UintToArith256(consensus.powLimit).GetCompact(true);
    hash = uint256{1};
    BOOST_CHECK(!CheckProofOfWork(hash, nBits, consensus));
}

BOOST_AUTO_TEST_CASE(CheckProofOfWork_test_overflow_target)
{
    const auto consensus = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    uint256 hash;
    unsigned int nBits{~0x00800000U};
    hash = uint256{1};
    BOOST_CHECK(!CheckProofOfWork(hash, nBits, consensus));
}

BOOST_AUTO_TEST_CASE(CheckProofOfWork_test_too_easy_target)
{
    const auto consensus = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    uint256 hash;
    unsigned int nBits;
    arith_uint256 nBits_arith = UintToArith256(consensus.powLimit);
    nBits_arith *= 2;
    nBits = nBits_arith.GetCompact();
    hash = uint256{1};
    BOOST_CHECK(!CheckProofOfWork(hash, nBits, consensus));
}

BOOST_AUTO_TEST_CASE(CheckProofOfWork_test_biger_hash_than_target)
{
    const auto consensus = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    uint256 hash;
    unsigned int nBits;
    arith_uint256 hash_arith = UintToArith256(consensus.powLimit);
    nBits = hash_arith.GetCompact();
    hash_arith *= 2; // hash > nBits
    hash = ArithToUint256(hash_arith);
    BOOST_CHECK(!CheckProofOfWork(hash, nBits, consensus));
}

BOOST_AUTO_TEST_CASE(CheckProofOfWork_test_zero_target)
{
    const auto consensus = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    uint256 hash;
    unsigned int nBits;
    arith_uint256 hash_arith{0};
    nBits = hash_arith.GetCompact();
    hash = ArithToUint256(hash_arith);
    BOOST_CHECK(!CheckProofOfWork(hash, nBits, consensus));
}

BOOST_AUTO_TEST_CASE(GetBlockProofEquivalentTime_test)
{
    const auto chainParams = CreateChainParams(*m_node.args, ChainType::MAIN);
    std::vector<CBlockIndex> blocks(10000);
    for (int i = 0; i < 10000; i++) {
        blocks[i].pprev = i ? &blocks[i - 1] : nullptr;
        blocks[i].nHeight = i;
        blocks[i].nTime = 1269211443 + i * chainParams->GetConsensus().nPowTargetSpacing;
        blocks[i].nBits = 0x207fffff; /* target 0x7fffff000... */
        blocks[i].nChainWork = i ? blocks[i - 1].nChainWork + GetBlockProof(blocks[i - 1]) : arith_uint256(0);
    }

    for (int j = 0; j < 1000; j++) {
        CBlockIndex *p1 = &blocks[m_rng.randrange(10000)];
        CBlockIndex *p2 = &blocks[m_rng.randrange(10000)];
        CBlockIndex *p3 = &blocks[m_rng.randrange(10000)];

        int64_t tdiff = GetBlockProofEquivalentTime(*p1, *p2, *p3, chainParams->GetConsensus());
        BOOST_CHECK_EQUAL(tdiff, p1->GetBlockTime() - p2->GetBlockTime());
    }
}

void sanity_check_chainparams(const ArgsManager& args, ChainType chain_type)
{
    const auto chainParams = CreateChainParams(args, chain_type);
    const auto consensus = chainParams->GetConsensus();

    // hash genesis is correct
    BOOST_CHECK_EQUAL(consensus.hashGenesisBlock, chainParams->GenesisBlock().GetHash());

    // target timespan is an even multiple of spacing
    BOOST_CHECK_EQUAL(consensus.nPowTargetTimespan % consensus.nPowTargetSpacing, 0);

    // genesis nBits is positive, doesn't overflow and is lower than powLimit
    arith_uint256 pow_compact;
    bool neg, over;
    pow_compact.SetCompact(chainParams->GenesisBlock().nBits, &neg, &over);
    BOOST_CHECK(!neg);
    BOOST_CHECK(pow_compact != 0);
    BOOST_CHECK(!over);
    if (chain_type == ChainType::TESTNET) {
        // XBTC testnet3 inherits a Bitcoin powLimit smaller than its genesis target.
        BOOST_CHECK(UintToArith256(consensus.powLimit) < pow_compact);
    } else {
        BOOST_CHECK(UintToArith256(consensus.powLimit) >= pow_compact);
        BOOST_CHECK(CheckProofOfWork(consensus.hashGenesisBlock, chainParams->GenesisBlock().nBits, consensus));
    }
}

BOOST_AUTO_TEST_CASE(ChainParams_MAIN_sanity)
{
    sanity_check_chainparams(*m_node.args, ChainType::MAIN);
}

BOOST_AUTO_TEST_CASE(ChainParams_REGTEST_sanity)
{
    sanity_check_chainparams(*m_node.args, ChainType::REGTEST);
}

BOOST_AUTO_TEST_CASE(ChainParams_TESTNET_sanity)
{
    sanity_check_chainparams(*m_node.args, ChainType::TESTNET);
}

BOOST_AUTO_TEST_CASE(ChainParams_TESTNET4_sanity)
{
    sanity_check_chainparams(*m_node.args, ChainType::TESTNET4);
}

BOOST_AUTO_TEST_CASE(ChainParams_SIGNET_sanity)
{
    sanity_check_chainparams(*m_node.args, ChainType::SIGNET);
}

BOOST_AUTO_TEST_SUITE_END()
