// Copyright (c) 2013-present The Bitcoin Core developers
// Copyright (c) 2026 The Bitcoin Knots developers
// Copyright (c) 2026 The XBTC Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <common/system.h>
#include <consensus/tx_check.h>
#include <consensus/validation.h>
#include <addresstype.h>
#include <key.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <hash.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <serialize.h>
#include <streams.h>
#include <test/data/sighash.json.h>
#include <test/data/unified_sighash.json.h>
#include <test/util/common.h>
#include <test/util/json.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <iostream>

#include <boost/test/unit_test.hpp>

#include <univalue.h>

// Old script.cpp SignatureHash function
uint256 static SignatureHashOld(CScript scriptCode, const CTransaction& txTo, unsigned int nIn, int nHashType)
{
    if (nIn >= txTo.vin.size())
    {
        return uint256::ONE;
    }
    CMutableTransaction txTmp(txTo);

    // In case concatenating two scripts ends up with two codeseparators,
    // or an extra one at the end, this prevents all those possible incompatibilities.
    FindAndDelete(scriptCode, CScript(OP_CODESEPARATOR));

    // Blank out other inputs' signatures
    for (unsigned int i = 0; i < txTmp.vin.size(); i++)
        txTmp.vin[i].scriptSig = CScript();
    txTmp.vin[nIn].scriptSig = scriptCode;

    // Blank out some of the outputs
    if ((nHashType & 0x1f) == SIGHASH_NONE)
    {
        // Wildcard payee
        txTmp.vout.clear();

        // Let the others update at will
        for (unsigned int i = 0; i < txTmp.vin.size(); i++)
            if (i != nIn)
                txTmp.vin[i].nSequence = 0;
    }
    else if ((nHashType & 0x1f) == SIGHASH_SINGLE)
    {
        // Only lock-in the txout payee at same index as txin
        unsigned int nOut = nIn;
        if (nOut >= txTmp.vout.size())
        {
            return uint256::ONE;
        }
        txTmp.vout.resize(nOut+1);
        for (unsigned int i = 0; i < nOut; i++)
            txTmp.vout[i].SetNull();

        // Let the others update at will
        for (unsigned int i = 0; i < txTmp.vin.size(); i++)
            if (i != nIn)
                txTmp.vin[i].nSequence = 0;
    }

    // Blank out other inputs completely, not recommended for open transactions
    if (nHashType & SIGHASH_ANYONECANPAY)
    {
        txTmp.vin[0] = txTmp.vin[nIn];
        txTmp.vin.resize(1);
    }

    // Serialize and hash
    HashWriter ss{};
    ss << TX_NO_WITNESS(txTmp) << nHashType;
    return ss.GetHash();
}

struct SigHashTest : BasicTestingSetup {
void RandomScript(CScript &script) {
    static const opcodetype oplist[] = {OP_FALSE, OP_1, OP_2, OP_3, OP_CHECKSIG, OP_IF, OP_VERIF, OP_RETURN, OP_CODESEPARATOR};
    script = CScript();
    int ops = (m_rng.randrange(10));
    for (int i=0; i<ops; i++)
        script << oplist[m_rng.randrange(std::size(oplist))];
}

void RandomTransaction(CMutableTransaction& tx, bool fSingle)
{
    tx.version = m_rng.rand32();
    tx.vin.clear();
    tx.vout.clear();
    tx.nLockTime = (m_rng.randbool()) ? m_rng.rand32() : 0;
    int ins = (m_rng.randbits(2)) + 1;
    int outs = fSingle ? ins : (m_rng.randbits(2)) + 1;
    for (int in = 0; in < ins; in++) {
        tx.vin.emplace_back();
        CTxIn &txin = tx.vin.back();
        txin.prevout.hash = Txid::FromUint256(m_rng.rand256());
        txin.prevout.n = m_rng.randbits(2);
        RandomScript(txin.scriptSig);
        txin.nSequence = (m_rng.randbool()) ? m_rng.rand32() : std::numeric_limits<uint32_t>::max();
    }
    for (int out = 0; out < outs; out++) {
        tx.vout.emplace_back();
        CTxOut &txout = tx.vout.back();
        txout.nValue = RandMoney(m_rng);
        RandomScript(txout.scriptPubKey);
    }
}
}; // struct SigHashTest

BOOST_FIXTURE_TEST_SUITE(sighash_tests, SigHashTest)

BOOST_AUTO_TEST_CASE(sighash_test)
{
    #if defined(PRINT_SIGHASH_JSON)
    std::cout << "[\n";
    std::cout << "\t[\"raw_transaction, script, input_index, hashType, signature_hash (result)\"],\n";
    int nRandomTests = 500;
    #else
    int nRandomTests = 50000;
    #endif
    for (int i=0; i<nRandomTests; i++) {
        int nHashType{int(m_rng.rand32())};
        CMutableTransaction txTo;
        RandomTransaction(txTo, (nHashType & 0x1f) == SIGHASH_SINGLE);
        CScript scriptCode;
        RandomScript(scriptCode);
        int nIn = m_rng.randrange(txTo.vin.size());

        uint256 sh, sho;
        sho = SignatureHashOld(scriptCode, CTransaction(txTo), nIn, nHashType);
        sh = SignatureHash(scriptCode, txTo, nIn, nHashType, 0, SigVersion::BASE);
        #if defined(PRINT_SIGHASH_JSON)
        DataStream ss;
        ss << TX_WITH_WITNESS(txTo);

        std::cout << "\t[\"" ;
        std::cout << HexStr(ss) << "\", \"";
        std::cout << HexStr(scriptCode) << "\", ";
        std::cout << nIn << ", ";
        std::cout << nHashType << ", \"";
        std::cout << sho.GetHex() << "\"]";
        if (i+1 != nRandomTests) {
          std::cout << ",";
        }
        std::cout << "\n";
        #endif
        BOOST_CHECK(sh == sho);
    }
    #if defined(PRINT_SIGHASH_JSON)
    std::cout << "]\n";
    #endif
}

// Goal: check that SignatureHash generates correct hash
BOOST_AUTO_TEST_CASE(sighash_from_data)
{
    UniValue tests = read_json(json_tests::sighash);

    for (unsigned int idx = 0; idx < tests.size(); idx++) {
        const UniValue& test = tests[idx];
        std::string strTest = test.write();
        if (test.size() < 1) // Allow for extra stuff (useful for comments)
        {
            BOOST_ERROR("Bad test: " << strTest);
            continue;
        }
        if (test.size() == 1) continue; // comment

        std::string raw_tx, raw_script, sigHashHex;
        int nIn, nHashType;
        uint256 sh;
        CTransactionRef tx;
        CScript scriptCode = CScript();

        try {
          // deserialize test data
          raw_tx = test[0].get_str();
          raw_script = test[1].get_str();
          nIn = test[2].getInt<int>();
          nHashType = test[3].getInt<int>();
          sigHashHex = test[4].get_str();

          SpanReader{ParseHex(raw_tx)} >> TX_WITH_WITNESS(tx);

          TxValidationState state;
          BOOST_CHECK_MESSAGE(CheckTransaction(*tx, state), strTest);
          BOOST_CHECK(state.IsValid());

          std::vector<unsigned char> raw = ParseHex(raw_script);
          scriptCode.insert(scriptCode.end(), raw.begin(), raw.end());
        } catch (...) {
          BOOST_ERROR("Bad test, couldn't deserialize data: " << strTest);
          continue;
        }

        sh = SignatureHash(scriptCode, *tx, nIn, nHashType, 0, SigVersion::BASE);
        BOOST_CHECK_MESSAGE(sh.GetHex() == sigHashHex, strTest);
    }
}

BOOST_AUTO_TEST_CASE(sighash_caching)
{
    // Get a script, transaction and parameters as inputs to the sighash function.
    CScript scriptcode;
    RandomScript(scriptcode);
    CScript diff_scriptcode{scriptcode};
    diff_scriptcode << OP_1;
    CMutableTransaction tx;
    RandomTransaction(tx, /*fSingle=*/false);
    const auto in_index{static_cast<uint32_t>(m_rng.randrange(tx.vin.size()))};
    const auto amount{m_rng.rand<CAmount>()};

    // Exercise the sighash function under both legacy and segwit v0.
    for (const auto sigversion: {SigVersion::BASE, SigVersion::WITNESS_V0}) {
        // For each, run it against all the 6 standard hash types and a few additional random ones.
        std::vector<int32_t> hash_types{{SIGHASH_ALL, SIGHASH_SINGLE, SIGHASH_NONE, SIGHASH_ALL | SIGHASH_ANYONECANPAY,
                                          SIGHASH_SINGLE | SIGHASH_ANYONECANPAY, SIGHASH_NONE | SIGHASH_ANYONECANPAY,
                                          SIGHASH_ANYONECANPAY, 0, std::numeric_limits<int32_t>::max()}};
        for (int i{0}; i < 10; ++i) {
            hash_types.push_back(i % 2 == 0 ? m_rng.rand<int8_t>() : m_rng.rand<int32_t>());
        }

        // Reuse the same cache across script types. This must not cause any issue as the cached value for one hash type must never
        // be confused for another (instantiating the cache within the loop instead would prevent testing this).
        SigHashCache cache;
        for (const auto hash_type: hash_types) {
            const bool expect_one{sigversion == SigVersion::BASE && ((hash_type & 0x1f) == SIGHASH_SINGLE) && in_index >= tx.vout.size()};

            // The result of computing the sighash should be the same with or without cache.
            const auto sighash_with_cache{SignatureHash(scriptcode, tx, in_index, hash_type, amount, sigversion, nullptr, &cache)};
            const auto sighash_no_cache{SignatureHash(scriptcode, tx, in_index, hash_type, amount, sigversion, nullptr, nullptr)};
            BOOST_CHECK_EQUAL(sighash_with_cache, sighash_no_cache);

            // Calling the cached version again should return the same value again.
            BOOST_CHECK_EQUAL(sighash_with_cache, SignatureHash(scriptcode, tx, in_index, hash_type, amount, sigversion, nullptr, &cache));

            // While here we might as well also check that the result for legacy is the same as for the old SignatureHash() function.
            if (sigversion == SigVersion::BASE) {
                BOOST_CHECK_EQUAL(sighash_with_cache, SignatureHashOld(scriptcode, CTransaction(tx), in_index, hash_type));
            }

            // Calling with a different scriptcode (for instance in case a CODESEP is encountered) will not return the cache value but
            // overwrite it. The sighash will always be different except in case of legacy SIGHASH_SINGLE bug.
            const auto sighash_with_cache2{SignatureHash(diff_scriptcode, tx, in_index, hash_type, amount, sigversion, nullptr, &cache)};
            const auto sighash_no_cache2{SignatureHash(diff_scriptcode, tx, in_index, hash_type, amount, sigversion, nullptr, nullptr)};
            BOOST_CHECK_EQUAL(sighash_with_cache2, sighash_no_cache2);
            if (!expect_one) {
                BOOST_CHECK_NE(sighash_with_cache, sighash_with_cache2);
            } else {
                BOOST_CHECK_EQUAL(sighash_with_cache, sighash_with_cache2);
                BOOST_CHECK_EQUAL(sighash_with_cache, uint256::ONE);
            }

            // Calling the cached version again should return the same value again.
            BOOST_CHECK_EQUAL(sighash_with_cache2, SignatureHash(diff_scriptcode, tx, in_index, hash_type, amount, sigversion, nullptr, &cache));

            // And if we store a different value for this scriptcode and hash type it will return that instead.
            {
                HashWriter h{};
                h << 42;
                cache.Store(hash_type, scriptcode, h);
                const auto stored_hash{h.GetHash()};
                BOOST_CHECK(cache.Load(hash_type, scriptcode, h));
                const auto loaded_hash{h.GetHash()};
                BOOST_CHECK_EQUAL(stored_hash, loaded_hash);
            }

            // And using this mutated cache with the sighash function will return the new value (except in the legacy SIGHASH_SINGLE bug
            // case in which it'll return 1).
            if (!expect_one) {
                BOOST_CHECK_NE(SignatureHash(scriptcode, tx, in_index, hash_type, amount, sigversion, nullptr, &cache), sighash_with_cache);
                HashWriter h{};
                BOOST_CHECK(cache.Load(hash_type, scriptcode, h));
                h << hash_type;
                const auto new_hash{h.GetHash()};
                BOOST_CHECK_EQUAL(SignatureHash(scriptcode, tx, in_index, hash_type, amount, sigversion, nullptr, &cache), new_hash);
            } else {
                BOOST_CHECK_EQUAL(SignatureHash(scriptcode, tx, in_index, hash_type, amount, sigversion, nullptr, &cache), uint256::ONE);
            }

            // Wipe the cache and restore the correct cached value for this scriptcode and hash_type before starting the next iteration.
            HashWriter dummy{};
            cache.Store(hash_type, diff_scriptcode, dummy);
            (void)SignatureHash(scriptcode, tx, in_index, hash_type, amount, sigversion, nullptr, &cache);
            BOOST_CHECK(cache.Load(hash_type, scriptcode, dummy) || expect_one);
        }
    }
}

/** Build a two-input, two-output transaction plus the outputs it spends. */
static void BuildUnifiedTestTx(CMutableTransaction& tx, std::vector<CTxOut>& spent, const CScript& script0, const CScript& script1)
{
    tx.version = 2;
    tx.nLockTime = 17;
    tx.vin.resize(2);
    tx.vout.resize(2);
    for (int i = 0; i < 2; ++i) {
        tx.vin[i].prevout = COutPoint(Txid::FromUint256(uint256{uint8_t(i + 1)}), i);
        tx.vin[i].nSequence = 0xfffffffe;
        tx.vout[i].nValue = 1000 * (i + 1);
        tx.vout[i].scriptPubKey = CScript() << OP_TRUE;
    }
    spent.clear();
    spent.emplace_back(5000, script0);
    spent.emplace_back(7000, script1);
}

static PrecomputedTransactionData MakeUnifiedTxdata(const CMutableTransaction& tx, std::vector<CTxOut> spent)
{
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::move(spent), /*force=*/true);
    return txdata;
}

BOOST_AUTO_TEST_CASE(unified_sighash_replay_protection)
{
    const CScript script0{CScript() << OP_1 << OP_CHECKSIG};
    const CScript script1{CScript() << OP_2 << OP_CHECKSIG};
    CMutableTransaction tx;
    std::vector<CTxOut> spent;
    BuildUnifiedTestTx(tx, spent, script0, script1);
    const auto txdata{MakeUnifiedTxdata(tx, spent)};

    for (const SigVersion sv : {SigVersion::BASE, SigVersion::WITNESS_V0}) {
        uint256 hf;
        BOOST_CHECK(SignatureHashUnified(hf, script0, tx, 0, SIGHASH_ALL | SIGHASH_UNIFIED, sv, txdata));
        const uint256 legacy{SignatureHash(script0, tx, 0, SIGHASH_ALL, spent[0].nValue, sv, &txdata)};
        // A signature made under one rule set is a signature over a different
        // message under the other, which is what protects against replay.
        BOOST_CHECK_NE(hf, legacy);
    }

    // The two script types are also separated from each other.
    uint256 base_hash, witness_hash;
    BOOST_CHECK(SignatureHashUnified(base_hash, script0, tx, 0, SIGHASH_ALL | SIGHASH_UNIFIED, SigVersion::BASE, txdata));
    BOOST_CHECK(SignatureHashUnified(witness_hash, script0, tx, 0, SIGHASH_ALL | SIGHASH_UNIFIED, SigVersion::WITNESS_V0, txdata));
    BOOST_CHECK_NE(base_hash, witness_hash);
}

BOOST_AUTO_TEST_CASE(unified_sighash_activation_invalidates_a_legacy_opt_in_byte)
{
    // The one thing activation takes away. A legacy signature whose hash type
    // byte already carries the opt-in bit is valid today: the legacy algorithm
    // reads 0x21 by its low bits and treats it as ALL. Once the rules are in
    // force that same byte means the signature opted in, so it is checked
    // against the unified message and stops verifying.
    const CScript script0{CScript() << OP_1 << OP_CHECKSIG};
    const CScript script1{CScript() << OP_2 << OP_CHECKSIG};
    CMutableTransaction tx;
    std::vector<CTxOut> spent;
    BuildUnifiedTestTx(tx, spent, script0, script1);
    const auto txdata{MakeUnifiedTxdata(tx, spent)};

    for (const SigVersion sv : {SigVersion::BASE, SigVersion::WITNESS_V0}) {
        // What a pre-fork signer committed to. The legacy algorithm serializes
        // the whole byte and then selects outputs by its low bits, so 0x21 has
        // a message of its own and spends as ALL.
        const uint256 before{SignatureHash(script0, tx, 0, SIGHASH_ALL | SIGHASH_UNIFIED,
                                           spent[0].nValue, sv, &txdata)};
        BOOST_CHECK_NE(before,
                       SignatureHash(script0, tx, 0, SIGHASH_ALL, spent[0].nValue, sv, &txdata));

        // What a verifier computes for that same byte once the rules apply.
        uint256 after;
        BOOST_CHECK(SignatureHashUnified(after, script0, tx, 0, SIGHASH_ALL | SIGHASH_UNIFIED, sv, txdata));

        // Different messages, so the old signature no longer verifies. A
        // checker that wrongly fell back to the legacy hash would make these
        // equal and this test would catch it.
        BOOST_CHECK_NE(before, after);
    }
}

BOOST_AUTO_TEST_CASE(unified_sighash_commits_to_all_spent_outputs)
{
    const CScript script0{CScript() << OP_1 << OP_CHECKSIG};
    const CScript script1{CScript() << OP_2 << OP_CHECKSIG};
    CMutableTransaction tx;
    std::vector<CTxOut> spent;
    BuildUnifiedTestTx(tx, spent, script0, script1);

    std::vector<CTxOut> lying{spent};
    lying[1].nValue += 100000; // misreport a different input's value

    const auto honest_data{MakeUnifiedTxdata(tx, spent)};
    const auto lying_data{MakeUnifiedTxdata(tx, lying)};

    // This is CVE-2020-14199: under BIP143 the sighash for input 0 does not
    // depend on input 1's amount, so a signer can be lied to about it and the
    // resulting signature stays valid.
    const uint256 legacy_honest{SignatureHash(script0, tx, 0, SIGHASH_ALL, spent[0].nValue, SigVersion::WITNESS_V0, &honest_data)};
    const uint256 legacy_lying{SignatureHash(script0, tx, 0, SIGHASH_ALL, spent[0].nValue, SigVersion::WITNESS_V0, &lying_data)};
    BOOST_CHECK_EQUAL(legacy_honest, legacy_lying);

    // Under the hardfork sighash the lie changes the message, so the signature
    // does not carry over.
    uint256 hf_honest, hf_lying;
    BOOST_CHECK(SignatureHashUnified(hf_honest, script0, tx, 0, SIGHASH_ALL | SIGHASH_UNIFIED, SigVersion::WITNESS_V0, honest_data));
    BOOST_CHECK(SignatureHashUnified(hf_lying, script0, tx, 0, SIGHASH_ALL | SIGHASH_UNIFIED, SigVersion::WITNESS_V0, lying_data));
    BOOST_CHECK_NE(hf_honest, hf_lying);

    // The same holds for a lie about another input's scriptPubKey.
    std::vector<CTxOut> lying_script{spent};
    lying_script[1].scriptPubKey = CScript() << OP_3 << OP_CHECKSIG;
    const auto lying_script_data{MakeUnifiedTxdata(tx, lying_script)};
    uint256 hf_lying_script;
    BOOST_CHECK(SignatureHashUnified(hf_lying_script, script0, tx, 0, SIGHASH_ALL | SIGHASH_UNIFIED, SigVersion::WITNESS_V0, lying_script_data));
    BOOST_CHECK_NE(hf_honest, hf_lying_script);
}

BOOST_AUTO_TEST_CASE(unified_sighash_single_out_of_range_fails)
{
    const CScript script0{CScript() << OP_1 << OP_CHECKSIG};
    CMutableTransaction tx;
    std::vector<CTxOut> spent;
    BuildUnifiedTestTx(tx, spent, script0, script0);
    tx.vout.resize(1); // input 1 now has no corresponding output
    const auto txdata{MakeUnifiedTxdata(tx, spent)};

    uint256 hash;
    // Legacy returns the sentinel 1, which a signature can match: the
    // SIGHASH_SINGLE bug. The hardfork sighash reports failure instead.
    BOOST_CHECK_EQUAL(SignatureHash(script0, tx, 1, SIGHASH_SINGLE, spent[1].nValue, SigVersion::BASE, &txdata), uint256::ONE);
    BOOST_CHECK(!SignatureHashUnified(hash, script0, tx, 1, SIGHASH_SINGLE | SIGHASH_UNIFIED, SigVersion::BASE, txdata));
    // In range it still works.
    BOOST_CHECK(SignatureHashUnified(hash, script0, tx, 0, SIGHASH_SINGLE | SIGHASH_UNIFIED, SigVersion::BASE, txdata));
}

BOOST_AUTO_TEST_CASE(unified_sighash_needs_spent_outputs)
{
    const CScript script0{CScript() << OP_1 << OP_CHECKSIG};
    CMutableTransaction tx;
    std::vector<CTxOut> spent;
    BuildUnifiedTestTx(tx, spent, script0, script0);

    // Without the spent outputs the sighash cannot be computed, and must fail
    // rather than fall back to a message a legacy signature would match.
    PrecomputedTransactionData bare;
    bare.Init(tx, {});
    uint256 hash;
    BOOST_CHECK(!SignatureHashUnified(hash, script0, tx, 0, SIGHASH_ALL | SIGHASH_UNIFIED, SigVersion::BASE, bare));
}

BOOST_AUTO_TEST_CASE(unified_sighash_taproot_keypath_roundtrip)
{
    FillableSigningProvider keystore;
    const CKey key{GenerateRandomKey()};
    BOOST_CHECK(keystore.AddKey(key));
    const XOnlyPubKey xpk{key.GetPubKey()};

    TaprootBuilder builder;
    builder.Finalize(xpk);
    const CScript spk{GetScriptForDestination(builder.GetOutput())};
    const uint256 merkle_root{};

    CMutableTransaction tx;
    std::vector<CTxOut> spent;
    BuildUnifiedTestTx(tx, spent, spk, spk);
    const auto txdata{MakeUnifiedTxdata(tx, spent)};

    auto verify = [&](const CMutableTransaction& t, bool hf) {
        MutableTransactionSignatureChecker checker{&t, 0, spent[0].nValue, txdata, MissingDataBehavior::ASSERT_FAIL};
        ScriptError err{SCRIPT_ERR_UNKNOWN_ERROR};
        auto flags = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT;
        if (hf) flags |= SCRIPT_VERIFY_UNIFIED_SIGHASH;
        return VerifyScript(t.vin[0].scriptSig, spk, &t.vin[0].scriptWitness, flags, checker, &err);
    };

    auto sign = [&](CMutableTransaction& t, bool hf, int hashtype) {
        MutableTransactionSignatureCreator creator{t, 0, spent[0].nValue, &txdata, {.sighash_type = hf ? ((hashtype ? hashtype : SIGHASH_ALL) | SIGHASH_UNIFIED) : hashtype}};
        std::vector<unsigned char> sig;
        if (!creator.CreateSchnorrSig(keystore, sig, xpk, nullptr, &merkle_root, SigVersion::TAPROOT)) return false;
        t.vin[0].scriptWitness.stack = {sig};
        return true;
    };

    // Opting in. BIP341 already commits the hash type byte, so setting the bit
    // is enough to move the message; no new format is involved.
    CMutableTransaction unified_tx{tx};
    BOOST_CHECK(sign(unified_tx, /*hf=*/true, SIGHASH_DEFAULT));
    BOOST_CHECK_EQUAL(unified_tx.vin[0].scriptWitness.stack[0].size(), 65U);
    BOOST_CHECK_EQUAL(unified_tx.vin[0].scriptWitness.stack[0].back(), SIGHASH_UNIFIED | SIGHASH_ALL);
    BOOST_CHECK(verify(unified_tx, /*hf=*/true));
    // A node that has not activated the fork rejects the byte as an undefined
    // hash type, which is what stops the spend being replayed there.
    BOOST_CHECK(!verify(unified_tx, /*hf=*/false));

    // Existing taproot spends keep working after activation, unchanged.
    CMutableTransaction legacy_tx{tx};
    BOOST_CHECK(sign(legacy_tx, /*hf=*/false, SIGHASH_DEFAULT));
    BOOST_CHECK_EQUAL(legacy_tx.vin[0].scriptWitness.stack[0].size(), 64U);
    BOOST_CHECK(verify(legacy_tx, /*hf=*/false));
    BOOST_CHECK(verify(legacy_tx, /*hf=*/true));

    // Every output type carries the bit, and each is rejected without the fork.
    for (const int base_type : {SIGHASH_ALL, SIGHASH_NONE, SIGHASH_SINGLE}) {
        for (const int acp : {0, int{SIGHASH_ANYONECANPAY}}) {
            CMutableTransaction t{tx};
            BOOST_CHECK(sign(t, /*hf=*/true, base_type | acp));
            BOOST_CHECK_EQUAL(t.vin[0].scriptWitness.stack[0].back(), SIGHASH_UNIFIED | base_type | acp);
            BOOST_CHECK(verify(t, /*hf=*/true));
            BOOST_CHECK(!verify(t, /*hf=*/false));
        }
    }
}

BOOST_AUTO_TEST_CASE(unified_sighash_tapscript_roundtrip)
{
    // The script path reaches the checker by a different route than the key
    // path, so it gets its own coverage rather than being assumed to follow.
    FillableSigningProvider keystore;
    const CKey key{GenerateRandomKey()};
    BOOST_CHECK(keystore.AddKey(key));
    const XOnlyPubKey xpk{key.GetPubKey()};

    const CScript leaf{CScript() << ToByteVector(xpk) << OP_CHECKSIG};
    const CKey internal{GenerateRandomKey()};
    const XOnlyPubKey internal_xpk{internal.GetPubKey()};

    TaprootBuilder builder;
    builder.Add(0, leaf, TAPROOT_LEAF_TAPSCRIPT);
    builder.Finalize(internal_xpk);
    const CScript spk{GetScriptForDestination(builder.GetOutput())};
    const TaprootSpendData spenddata{builder.GetSpendData()};
    const auto control_blocks{spenddata.scripts.at({std::vector<unsigned char>(leaf.begin(), leaf.end()), TAPROOT_LEAF_TAPSCRIPT})};
    BOOST_REQUIRE(!control_blocks.empty());
    const std::vector<unsigned char> control{*control_blocks.begin()};

    CMutableTransaction tx;
    std::vector<CTxOut> spent;
    BuildUnifiedTestTx(tx, spent, spk, spk);
    const auto txdata{MakeUnifiedTxdata(tx, spent)};
    const uint256 leaf_hash{ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, leaf)};

    auto verify = [&](const CMutableTransaction& t, bool hf) {
        MutableTransactionSignatureChecker checker{&t, 0, spent[0].nValue, txdata, MissingDataBehavior::ASSERT_FAIL};
        ScriptError err{SCRIPT_ERR_UNKNOWN_ERROR};
        auto flags = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT;
        if (hf) flags |= SCRIPT_VERIFY_UNIFIED_SIGHASH;
        return VerifyScript(t.vin[0].scriptSig, spk, &t.vin[0].scriptWitness, flags, checker, &err);
    };

    auto sign = [&](CMutableTransaction& t, bool hf) {
        MutableTransactionSignatureCreator creator{t, 0, spent[0].nValue, &txdata, {.sighash_type = hf ? SIGHASH_ALL | SIGHASH_UNIFIED : SIGHASH_DEFAULT}};
        std::vector<unsigned char> sig;
        if (!creator.CreateSchnorrSig(keystore, sig, xpk, &leaf_hash, nullptr, SigVersion::TAPSCRIPT)) return false;
        t.vin[0].scriptWitness.stack = {sig, std::vector<unsigned char>(leaf.begin(), leaf.end()), control};
        return true;
    };

    CMutableTransaction unified_tx{tx};
    BOOST_CHECK(sign(unified_tx, /*hf=*/true));
    BOOST_CHECK_EQUAL(unified_tx.vin[0].scriptWitness.stack[0].size(), 65U);
    BOOST_CHECK(verify(unified_tx, /*hf=*/true));
    BOOST_CHECK(!verify(unified_tx, /*hf=*/false));

    CMutableTransaction legacy_tx{tx};
    BOOST_CHECK(sign(legacy_tx, /*hf=*/false));
    BOOST_CHECK_EQUAL(legacy_tx.vin[0].scriptWitness.stack[0].size(), 64U);
    BOOST_CHECK(verify(legacy_tx, /*hf=*/false));
    BOOST_CHECK(verify(legacy_tx, /*hf=*/true));
}

BOOST_AUTO_TEST_CASE(unified_sighash_commitment_set)
{
    for (int iter = 0; iter < 200; ++iter) {
        const size_t n_in{size_t{1} + m_rng.randrange<size_t>(3)};
        const size_t n_out{size_t{1} + m_rng.randrange<size_t>(3)};

        CMutableTransaction tx;
        tx.version = m_rng.rand32();
        tx.nLockTime = m_rng.rand32();
        std::vector<CTxOut> spent;
        for (size_t i = 0; i < n_in; ++i) {
            CTxIn in;
            in.prevout = COutPoint(Txid::FromUint256(m_rng.rand256()), m_rng.rand32());
            in.nSequence = m_rng.rand32();
            in.scriptSig = CScript() << std::vector<unsigned char>(m_rng.randrange(8), 0x51);
            tx.vin.push_back(in);
            spent.emplace_back(CAmount(m_rng.randrange(21000000ULL * COIN)),
                               CScript() << OP_1 << std::vector<unsigned char>(1 + m_rng.randrange(4), 0x52));
        }
        for (size_t i = 0; i < n_out; ++i) {
            tx.vout.emplace_back(CAmount(m_rng.randrange(21000000ULL * COIN)),
                                 CScript() << OP_2 << std::vector<unsigned char>(1 + m_rng.randrange(4), 0x53));
        }

        const unsigned int nIn = m_rng.randrange(n_in);
        const CScript script_code{CScript() << OP_1 << std::vector<unsigned char>(1 + m_rng.randrange(6), 0x54)};
        const SigVersion sv{m_rng.randbool() ? SigVersion::BASE : SigVersion::WITNESS_V0};
        const int32_t base_type{m_rng.randbool() ? SIGHASH_ALL : (m_rng.randbool() ? SIGHASH_NONE : SIGHASH_SINGLE)};
        const bool acp{m_rng.randbool()};
        const int32_t ht{base_type | (acp ? SIGHASH_ANYONECANPAY : 0) | SIGHASH_UNIFIED};

        auto hash_of = [&](const CMutableTransaction& t, const std::vector<CTxOut>& sp,
                           const CScript& sc, uint256& out) {
            PrecomputedTransactionData d;
            d.Init(t, std::vector<CTxOut>{sp}, /*force=*/true);
            return SignatureHashUnified(out, sc, t, nIn, ht, sv, d);
        };

        uint256 base_hash;
        if (!hash_of(tx, spent, script_code, base_hash)) continue; // SINGLE with no output

        // Deterministic.
        uint256 again;
        BOOST_CHECK(hash_of(tx, spent, script_code, again));
        BOOST_CHECK_EQUAL(base_hash, again);

        // Not committed: this input's scriptSig, and the witness. Both are
        // where the signature itself lives, so committing to them would be
        // circular.
        {
            CMutableTransaction m{tx};
            m.vin[nIn].scriptSig = CScript() << OP_16 << OP_16;
            uint256 h;
            BOOST_CHECK(hash_of(m, spent, script_code, h));
            BOOST_CHECK_EQUAL(base_hash, h);
        }

        // Committed: the scriptCode.
        {
            uint256 h;
            BOOST_CHECK(hash_of(tx, spent, CScript() << OP_1 << OP_16, h));
            BOOST_CHECK_NE(base_hash, h);
        }

        // Committed: this input's own value and scriptPubKey, always.
        {
            std::vector<CTxOut> sp{spent};
            sp[nIn].nValue += 1;
            uint256 h;
            BOOST_CHECK(hash_of(tx, sp, script_code, h));
            BOOST_CHECK_NE(base_hash, h);
        }
        {
            std::vector<CTxOut> sp{spent};
            sp[nIn].scriptPubKey = CScript() << OP_16;
            uint256 h;
            BOOST_CHECK(hash_of(tx, sp, script_code, h));
            BOOST_CHECK_NE(base_hash, h);
        }

        // Other inputs' values and scripts: committed unless ANYONECANPAY.
        if (n_in > 1) {
            const size_t other{(nIn + 1) % n_in};
            std::vector<CTxOut> sp{spent};
            sp[other].nValue += 1;
            uint256 h;
            BOOST_CHECK(hash_of(tx, sp, script_code, h));
            if (acp) {
                BOOST_CHECK_EQUAL(base_hash, h);
            } else {
                BOOST_CHECK_NE(base_hash, h);
            }
        }

        // Outputs: committed under ALL; under SINGLE only the matching one.
        if (base_type != SIGHASH_NONE) {
            const size_t target{base_type == SIGHASH_SINGLE ? nIn : 0};
            if (target < n_out) {
                CMutableTransaction m{tx};
                m.vout[target].nValue += 1;
                uint256 h;
                BOOST_CHECK(hash_of(m, spent, script_code, h));
                BOOST_CHECK_NE(base_hash, h);
            }
        } else {
            CMutableTransaction m{tx};
            m.vout[0].nValue += 1;
            uint256 h;
            BOOST_CHECK(hash_of(m, spent, script_code, h));
            BOOST_CHECK_EQUAL(base_hash, h);
        }

        // Locktime and version are always committed.
        {
            CMutableTransaction m{tx};
            m.nLockTime ^= 1;
            uint256 h;
            BOOST_CHECK(hash_of(m, spent, script_code, h));
            BOOST_CHECK_NE(base_hash, h);
        }
        {
            CMutableTransaction m{tx};
            m.version ^= 1;
            uint256 h;
            BOOST_CHECK(hash_of(m, spent, script_code, h));
            BOOST_CHECK_NE(base_hash, h);
        }

        // The two script types never share a message.
        {
            uint256 h;
            PrecomputedTransactionData d;
            d.Init(tx, std::vector<CTxOut>{spent}, /*force=*/true);
            BOOST_CHECK(SignatureHashUnified(h, script_code, tx, nIn, ht,
                                        sv == SigVersion::BASE ? SigVersion::WITNESS_V0 : SigVersion::BASE, d));
            BOOST_CHECK_NE(base_hash, h);
        }
    }
}


BOOST_AUTO_TEST_CASE(unified_ecdsa_roundtrip)
{
    FillableSigningProvider provider;
    const auto key{GenerateRandomKey()};
    BOOST_REQUIRE(provider.AddKey(key));
    const auto pubkey = key.GetPubKey();
    const CScript script = CScript() << ToByteVector(pubkey) << OP_CHECKSIG;
    for (auto sv : {SigVersion::BASE, SigVersion::WITNESS_V0}) {
        CMutableTransaction tx;
        std::vector<CTxOut> spent;
        const CScript spk{sv == SigVersion::BASE ? script : GetScriptForDestination(WitnessV0ScriptHash(script))};
        BuildUnifiedTestTx(tx, spent, spk, spk);
        const auto txdata = MakeUnifiedTxdata(tx, spent);
        for (int base : {SIGHASH_ALL, SIGHASH_NONE, SIGHASH_SINGLE}) {
            for (int acp : {0, int{SIGHASH_ANYONECANPAY}}) {
                const SignOptions options{.sighash_type = base | acp | SIGHASH_UNIFIED};
                MutableTransactionSignatureCreator creator{tx, 0, spent[0].nValue, &txdata, options};
                std::vector<unsigned char> sig;
                BOOST_REQUIRE(creator.CreateSig(provider, sig, pubkey.GetID(), script, sv));
                BOOST_REQUIRE_EQUAL(sig.back(), options.sighash_type);
                if (sv == SigVersion::BASE) tx.vin[0].scriptSig = CScript() << sig;
                else tx.vin[0].scriptWitness.stack = {sig, {script.begin(), script.end()}};

                const auto check = [&](script_verify_flags flags) {
                    return VerifyScript(tx.vin[0].scriptSig, spk, &tx.vin[0].scriptWitness,
                                        flags, creator.Checker());
                };
                const auto flags = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS;
                BOOST_CHECK(check(flags | SCRIPT_VERIFY_UNIFIED_SIGHASH));
                BOOST_CHECK(!check(flags));
                MutableTransactionSignatureCreator incomplete{tx, 0, spent[0].nValue, options};
                BOOST_CHECK(!incomplete.CreateSig(provider, sig, pubkey.GetID(), script, sv));
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(unified_sighash_vectors)
{
    UniValue tests = read_json(json_tests::unified_sighash);
    size_t checked{0};

    for (unsigned int idx = 1; idx < tests.size(); idx++) {
        const UniValue& test = tests[idx];
        BOOST_REQUIRE_MESSAGE(test.size() == 7, "bad vector at " << idx);

        const std::vector<unsigned char> sc_bytes{ParseHex(test[0].get_str())};
        const CScript script_code(sc_bytes.begin(), sc_bytes.end());
        CMutableTransaction tx;
        {
            SpanReader{ParseHex(test[1].get_str())} >> TX_NO_WITNESS(tx);
        }
        const unsigned int in_idx{(unsigned int)test[2].getInt<int>()};
        const int32_t hash_type{test[3].getInt<int>()};
        const int script_type{test[4].getInt<int>()};
        SigVersion sv{SigVersion::BASE};
        switch (script_type) {
        case 0: sv = SigVersion::BASE; break;
        case 1: sv = SigVersion::WITNESS_V0; break;
        case 2: sv = SigVersion::TAPROOT; break;
        case 3: sv = SigVersion::TAPSCRIPT; break;
        default: BOOST_FAIL("bad script type at " << idx);
        }

        std::vector<CTxOut> spent;
        for (const UniValue& utxo : test[5].getValues()) {
            const std::vector<unsigned char> spk{ParseHex(utxo[1].get_str())};
            spent.emplace_back(CAmount{utxo[0].getInt<int64_t>()}, CScript(spk.begin(), spk.end()));
        }
        // The vectors carry the raw hash bytes; uint256::FromHex would reverse them.
        const std::vector<unsigned char> exp_bytes{ParseHex(test[6].get_str())};
        BOOST_REQUIRE_EQUAL(exp_bytes.size(), 32u);
        const uint256 expected{std::span{exp_bytes}};

        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::move(spent), /*force=*/true);

        // Taproot carries context from outside the transaction; for these
        // vectors there is no annex and no OP_CODESEPARATOR.
        ScriptExecutionData execdata;
        execdata.m_annex_init = true;
        execdata.m_annex_present = false;
        if (sv == SigVersion::TAPSCRIPT) {
            execdata.m_tapleaf_hash_init = true;
            execdata.m_tapleaf_hash = ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, script_code);
            execdata.m_codeseparator_pos_init = true;
            execdata.m_codeseparator_pos = 0xFFFFFFFF;
        }
        const bool taproot{sv == SigVersion::TAPROOT || sv == SigVersion::TAPSCRIPT};

        uint256 got;
        BOOST_REQUIRE_MESSAGE(SignatureHashUnified(got, script_code, tx, in_idx, hash_type, sv, txdata,
                                              taproot ? &execdata : nullptr),
                              "vector " << idx << " should be computable");
        BOOST_CHECK_MESSAGE(got == expected,
                            "vector " << idx << ": got " << got.GetHex() << " want " << expected.GetHex());
        ++checked;
    }
    BOOST_CHECK_EQUAL(checked, tests.size() - 1);
    BOOST_CHECK_GE(checked, 140u);
}

BOOST_AUTO_TEST_SUITE_END()
