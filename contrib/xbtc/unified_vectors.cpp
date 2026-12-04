// Copyright (c) 2026-present The XBTC Core developers
// Distributed under the MIT software license, see the accompanying file COPYING.

#include <script/interpreter.h>
#include <util/translation.h>

#include <cstdio>

const TranslateFn G_TRANSLATION_FUN{nullptr};

// Build and run this source against each implementation. Each row identifies
// the changed field, input index, script version, raw hash-type byte and result.
int main()
{
    enum Mutation {
        BASELINE, VERSION, LOCKTIME, OUTPOINT_HASH, OUTPOINT_INDEX, SEQUENCE, SCRIPTSIG, WITNESS,
        AMOUNT, PREV_SCRIPT, OUTPUT_AMOUNT, OUTPUT_SCRIPT, SCRIPT_CODE, ANNEX_PRESENT, ANNEX_HASH,
        LEAF, CODE_SEPARATOR, NO_SPENT, NO_EXEC, NO_ANNEX_INIT, NO_LEAF, NO_SEPARATOR, NO_OUTPUT,
    };
    for (int field = BASELINE; field <= NO_OUTPUT; ++field) {
        CMutableTransaction tx;
        tx.version = 2;
        tx.nLockTime = 0xff00ff00;
        std::vector<CTxOut> spent;
        for (uint8_t i = 0; i < 2; ++i) {
            tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{i}), i});
            tx.vin.back().nSequence = 0xfffffffe - i;
            spent.emplace_back(50'000 + i, CScript{} << OP_1 << i);
            tx.vout.emplace_back(40'000 + i, CScript{} << OP_2 << i);
        }
        CScript script_code = CScript{} << OP_3;
        ScriptExecutionData exec{};
        exec.m_annex_init = exec.m_annex_present = true;
        exec.m_annex_hash = uint256{5};
        exec.m_tapleaf_hash_init = exec.m_codeseparator_pos_init = true;
        exec.m_tapleaf_hash = uint256{6};
        exec.m_codeseparator_pos = 0xffffffff;
        switch (field) {
        case VERSION: ++tx.version; break;
        case LOCKTIME: ++tx.nLockTime; break;
        case OUTPOINT_HASH: tx.vin[1].prevout.hash = Txid::FromUint256(uint256{3}); break;
        case OUTPOINT_INDEX: ++tx.vin[1].prevout.n; break;
        case SEQUENCE: ++tx.vin[1].nSequence; break;
        case SCRIPTSIG: tx.vin[1].scriptSig << OP_4; break;
        case WITNESS: tx.vin[1].scriptWitness.stack = {{1}}; break;
        case AMOUNT: ++spent[1].nValue; break;
        case PREV_SCRIPT: spent[1].scriptPubKey << OP_5; break;
        case OUTPUT_AMOUNT: ++tx.vout[1].nValue; break;
        case OUTPUT_SCRIPT: tx.vout[1].scriptPubKey << OP_6; break;
        case SCRIPT_CODE: script_code << OP_7; break;
        case ANNEX_PRESENT: exec.m_annex_present = false; break;
        case ANNEX_HASH: exec.m_annex_hash = uint256{7}; break;
        case LEAF: exec.m_tapleaf_hash = uint256{8}; break;
        case CODE_SEPARATOR: exec.m_codeseparator_pos = 17; break;
        case NO_ANNEX_INIT: exec.m_annex_init = false; break;
        case NO_LEAF: exec.m_tapleaf_hash_init = false; break;
        case NO_SEPARATOR: exec.m_codeseparator_pos_init = false; break;
        case NO_OUTPUT: tx.vout.resize(1); break;
        }
        PrecomputedTransactionData data;
        if (field != NO_SPENT) data.Init(tx, std::move(spent), true);
        for (unsigned input = 0; input < tx.vin.size(); ++input) {
            for (const SigVersion sv : {SigVersion::BASE, SigVersion::WITNESS_V0, SigVersion::TAPROOT, SigVersion::TAPSCRIPT}) {
                for (int ht = 0; ht <= 0xff; ++ht) {
                    uint256 hash;
                    bool ok = SignatureHashUnified(hash, script_code, tx, input, ht, sv, data, field == NO_EXEC ? nullptr : &exec);
                    std::printf("%d %u %u %d %s\n", field, input, unsigned(sv), ht, ok ? hash.GetHex().c_str() : "-");
                }
            }
        }
    }
}
