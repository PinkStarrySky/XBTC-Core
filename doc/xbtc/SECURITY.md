# XBTC Core security review

The four named fixes are ancestors of f0de87f040621468b956f01f526a43a010310501. Git ancestry was checked for each fixing commit. XBTC modifications retain the corresponding code paths from Core 32.1.

| Advisory | Upstream commits | Retained protection |
| --- | --- | --- |
| [CVE-2026-117346](https://bitcoincore.org/en/2026/10/28/disclose-undo-overflow/) | 98f204f51b, 09a3519e3b | 64-bit flat-file positions and Windows positioning calls. Block-index header changes preserve position fields. Upstream identifies continuing filesystem and 32-bit platform limitations. |
| [CVE-2026-117348](https://bitcoincore.org/en/2026/11/20/disclose-orphan-inv-stall/) | 1278a5970d | Per-message deduplication of transaction INVs. The XBTC 29.x backport is unnecessary. |
| [CVE-2026-117349](https://bitcoincore.org/en/2026/10/28/disclose-fpausesend-oom/) | fc1dae6407 | Paused-send peers are subject to timeout handling. |
| [CVE-2026-117350](https://bitcoincore.org/en/2026/10/28/disclose-tcp-oom/) | a4b4cefc14 | Socket exception monitoring respects read backpressure on select-based platforms. |

The upstream [security advisory index](https://bitcoincore.org/en/security-advisories/) covers additional inherited fixes. No older peer-processing or database implementation was substituted for the v32 machinery.

## Consensus and parser review

The known ASERT wrap is an ongoing network risk. Sustained slow block production can make the historical target unexpectedly harder. ASERT.md quantifies the reachable disagreements. Deploying the correction independently would create different block acceptance rules.

The extended header reads a fixed 84-byte extension. Its lengths and offsets do not allocate from peer-controlled lengths. Time-offset wrap uses unsigned arithmetic. The mask count fits one byte and its largest byte index is 31. Block hashes use fresh local state. Concurrent validation continues to use the Core validation/chainstate locking and script check queue. Mixed RDTS input flags bypass the transaction-level execution cache. Mutation classification of body-count mismatches permits retransmission without poisoning the header's validity.

Full-header processing costs more CPU and memory than the upstream 80-byte format. The extended compressed header occupies 136 bytes on the tested builds. A mainnet lookahead of 15,400 headers uses about 2 MiB per peer before container overhead. Header pre-sync preserves the bounded queue, elapsed-time commitment budget, per-session salts, work threshold, connection checks and second-pass comparison. Mainnet has no configured minimum chainwork floor, matching the reference. Bootstrapping relies on peer selection and independently verified work.

The mainnet seed list has two numeric peers. Real peer diversity, pool workload, long-running memory behavior and performance under production traffic were outside the isolated tests. Address prefixes overlap Bitcoin's. The wallet GUI uses an XBTC-specific payment URI and settings namespace. Production RPC and wallet backups require operator-controlled access.

All state-changing operations in the rehearsals targeted disposable nodes. Historical data came from read-only loopback RPC calls. The reference service, its storage and its software remained outside the development-node paths.
