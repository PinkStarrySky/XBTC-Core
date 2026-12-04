# XBTC difficulty and arithmetic review

## Production rule

XBTC v0.2.2-xbtc derives the target for a candidate at height `h` from its parent timestamp `t` and the genesis header. Mainnet sets spacing to 600 seconds, half-life to 172800 seconds, and has no delayed-block exception. The anchor time is 1790871200. The anchor target is the mantissa 0x0ffff0 shifted left 216 bits (genesis bits 0x1e0ffff0). The limit is 2^240−1, which encodes to 0x1f00ffff. Mainnet genesis uses its own fixed target. No target shift is applied at height 1.

Let D = t − 1790871200 − 600h. Compute E by truncating D × 65536 / 172800 toward zero. Split E into s = floor(E / 65536) and f = E − 65536s, with 0 ≤ f < 65536. The multiplicative integer factor is

```
F = 65536 + floor((195766423245049 f + 971821376 f² + 5127 f³ + 2^47) / 2^48)
```

The reference multiplies the anchor by F in unsigned 256-bit arithmetic. For s ≤ −256 it returns target one. For s ≥ 15 it returns the compact limit. Otherwise it shifts the product by s, right for negative s and left for positive s. The left shift wraps modulo 2^256. It then shifts right by 16, clamps to [1, powLimit], and encodes in unsigned compact format. Testnet3 and testnet4 use the compact limit when the candidate timestamp is strictly greater than its parent's time plus twice the spacing. The exception also applies at interval boundaries. Regtest returns its parent's bits before considering the delayed-block exception.

The primary patch series preserves this arithmetic. Header presync, redownload, block acceptance and mining use the same target calculation. The Core BIP94 timestamp check at interval boundaries remains active on testnet4. The reference derives this check independently of its per-block DAA.

## Separate correction

Commit `993af4cbc9b5bc685ddd6477efd759cbb25d8391` on `review/asert-correction` changes the arithmetic and the corresponding two regression-vector expectations. Its parent is `9fd62742e6eb9fa5b9a1abbecc57a49846b7980c`. The patch under `corrections/` applies independently of the remaining production changes. The correction first multiplies the anchor's at-most-23-bit compact mantissa by the at-most-17-bit factor in a 64-bit unsigned integer. It combines the compact exponent, s, and the division by 65536 into one net shift. A comparison against the shifted target limit precedes any left shift. The clamp and compact encoding follow the original schedule. Applying the patch to mainnet requires coordinated consensus adoption.

## Where the results differ

All ranges below are inclusive integer seconds of mainnet D. For D below 3 half-lives the unshifted product fits in 253 bits and no positive shift can discard a significant bit. For s ≥ 15 the reference returns the limit explicitly and the mathematical target already exceeds it. We enumerated every second between these bounds, comparing the final compact bits.

| First | Last |
|---:|---:|
| 691208 | 864002 |
| 864008 | 1036802 |
| 1036808 | 1209602 |
| 1209608 | 1382402 |
| 1382408 | 1555202 |
| 1555208 | 1728002 |
| 1728008 | 1900802 |
| 1900808 | 2073602 |
| 2073608 | 2246402 |
| 2246408 | 2419202 |
| 2419208 | 2591999 |

At D=691207 both return 0x1f00ffff. At 691208 the reference returns 0x1d00fffe and the corrected rule returns 0x1f00ffff. The answers briefly coincide again after each subsequent whole half-life. At 2591999 the reference returns 0x1f00f400, then both return the limit from 2592000 onward. More negative deviations eventually clamp to target one in both implementations. At D=−3 the result is 0x1e0fffe8, at −2 through +2 it is 0x1e0ffff0, and at +3 it is 0x1e0fffff.

## Mainnet observations

The December 4, 2026 snapshot ends at height 19777, block `0000000000000030c3bb838518aa7a295596b3cfa5a8384cb6dfd724f3b02f1c`, timestamp 1796421552. We compared every non-genesis header's actual bits to the original C++, ported C++, corrected C++, and Python results. All 19777 matched. Parent deviations including the observed tip ranged from −6528467 to +5617. Tip deviation is −6316448, and both implementations require 0x1a00ae69 for its immediate successor.

On descendants of this tip, assuming the chain stalls, the earliest parent capable of entering the first divergence interval is at height 19778. Its timestamp must be at least 1790871200 + 600×19779 + 691208 = 1803429808. Mainnet requires a timestamp strictly above the parent's median time past and at most the receiving node's clock plus 7200 seconds. A parent at that threshold passes the timestamp bounds first at node time **2027-02-23 22:43:28 UTC**. The first possible disagreeing child on that continuation is height 19779. One unusually late parent timestamp is sufficient because difficulty reads the parent header time directly. This bound conditions on this particular ancestry and excludes mining time. Each additional intervening block raises the threshold by ten minutes. A reorganisation would change the pertinent height and ancestry.

## Reproduction

Run from the workspace root with the two CMake trees already configured and the correction worktree at `build/asert-correction`. These commands build only the ASERT calculation for differential checking. The full-node builds and checks are recorded in TESTING.md.

```bash
mkdir -p build/asert-check
compile_asert() {
    local tree="$1" config="$2" name="$3"
    shift 3
    c++ -O2 -std=c++20 -ffunction-sections -fdata-sections "$@" \
        -I"build/$config/src" -I"$tree/src" bitcoin/contrib/xbtc/asert_vectors.cpp \
        "$tree/src/pow.cpp" "$tree/src/arith_uint256.cpp" -Wl,--gc-sections \
        -o "build/asert-check/$name"
}
compile_asert bitcoinknotscash reference reference -DREFERENCE
compile_asert bitcoin native legacy
compile_asert build/asert-correction native corrected
python3 -B bitcoin/contrib/xbtc/asert.py --ranges
python3 -B bitcoin/contrib/xbtc/asert.py --history rehearsal/snapshot/headers.jsonl
python3 -B bitcoin/contrib/xbtc/verify_asert.py build/asert-check/{reference,legacy,corrected}
python3 -B bitcoin/contrib/xbtc/verify_asert.py build/asert-check/{reference,legacy,corrected} \
    --history rehearsal/snapshot/headers.jsonl
python3 -B bitcoin/contrib/xbtc/genesis.py
```

Native GCC verified **2764803 consecutive inputs**, D = −172801 through +2592001 inclusive, and the **19777 historical inputs**. For the consecutive sweep each harness emits four little-endian bytes per target. SHA-256 of both the reference and primary output streams is `a966c2ec9d50d1e08c713675c8d9ccf300513084da24aab4c6e1bb49167c54c9`. The corrected output stream has SHA-256 `1f754309fb825c02e6991a1cbe8de128823fb71c0f760d9b531a6ee1e2920a1d`. The independent genesis serializer verified its header hash, transaction ID, merkle root and PoW.

GCC AddressSanitizer and UndefinedBehaviorSanitizer builds of the primary and corrected harnesses used `-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer` in place of `-O2`. Both sweeps produced byte-identical output to their optimized builds and completed without ASan or UBSan reports using `ASAN_OPTIONS=detect_leaks=0`. LeakSanitizer failed its own process-inspection step under sandbox tracing during the first runs, so these results exclude leak checking.

Cross-built MinGW-w64 x86-64 and Linux AArch64 GCC harnesses also produced the same two 2764803-target sweep SHA-256 digests under unprivileged Wine and QEMU user-mode respectively. These runs cover arithmetic and binary output, independently of any full-node platform tests.

Both emulated platforms also computed the required nBits for every one of the 19,777 captured non-genesis mainnet blocks using both the legacy and corrected binaries. Each stream matched all four little-endian bytes of every recorded target and had SHA-256 `bd756bd131d23400827f2ddc5f33c2745821ad20e75987b13b4d54a3a341b9a2`. The verification below includes the native reference and Python oracle.

```sh
python3 -B bitcoin/contrib/xbtc/verify_asert.py build/asert-check/reference \
    build/cross-vectors/asert-legacy-aarch64 build/cross-vectors/asert-corrected-aarch64 \
    --runner qemu-aarch64 --history rehearsal/snapshot/headers.jsonl
bash bitcoin/contrib/xbtc/isolated.sh bash build/cross-vectors/wine-env.sh \
    python3 -B bitcoin/contrib/xbtc/verify_asert.py build/asert-check/reference \
    build/cross-vectors/asert-legacy.exe build/cross-vectors/asert-corrected.exe \
    --runner /usr/lib/wine/wine64 --history rehearsal/snapshot/headers.jsonl
```
