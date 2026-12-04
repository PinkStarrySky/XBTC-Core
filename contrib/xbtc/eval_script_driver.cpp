// Copyright (c) 2026-present The XBTC Core developers
// Distributed under the MIT software license, see the accompanying file COPYING.

#include <test/fuzz/fuzz.h>
#include <util/translation.h>
#include <random>
#include <vector>

const TranslateFn G_TRANSLATION_FUN{nullptr};
void FuzzFrameworkRegisterTarget(std::string_view, TypeTestOneInput, FuzzTargetOptions) {}
void eval_script_fuzz_target(FuzzBufferType);

int main()
{
    std::mt19937_64 rng{0x58425443};
    for (int i = 0; i < 100000; ++i) {
        std::vector<uint8_t> data(8 + rng() % 600);
        for (auto& b : data) b = rng();
        // Alternate unstructured scripts with valid PUSHDATA2 encodings.
        if (i % 2 == 0) {
            unsigned size = 254 + rng() % 6;
            data.resize(size + 3 + 8);
            data[0] = 0x4d;
            data[1] = size & 255;
            data[2] = size >> 8;
        }
        eval_script_fuzz_target(data);
    }
}
