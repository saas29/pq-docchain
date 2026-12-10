| Scheme | Backend | keygen ms | sign ms mean ± sd | sign median | sign p95 | verify ms mean ± sd | verify median | verify p95 | pk B | sig B | ledger B/block | block validation ms |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| ML-DSA-44 | dilithium-py | 5.03 ± 0.77 | 30.97 ± 19.40 | 24.30 | 67.73 | 5.84 ± 0.52 | 5.71 | 7.00 | 1312 | 2420 | 7974 | 6.84 |
| ML-DSA-65 | dilithium-py | 9.53 ± 1.57 | 61.28 ± 39.41 | 46.01 | 143.03 | 10.92 ± 0.96 | 10.83 | 12.56 | 1952 | 3309 | 11032 | 11.09 |
| ML-DSA-87 | dilithium-py | 15.30 ± 1.14 | 67.10 ± 40.13 | 54.72 | 147.45 | 16.97 ± 1.62 | 16.72 | 18.33 | 2592 | 4627 | 14948 | 16.58 |
| ECDSA-P256 | cryptography | 0.03 ± 0.00 | 0.05 ± 0.01 | 0.05 | 0.06 | 0.09 ± 0.02 | 0.08 | 0.09 | 65 | 70-72 | 782 | 0.11 |

N=100 trials per primitive, M=200 blocks (1 tx each). Python 3.11.9, Intel64 Family 6 Model 154 Stepping 4, GenuineIntel. Times are mean ± population stdev, median and 95th percentile. ECDSA signature length varies (DER), shown as a range over N signatures. Ledger B/block = canonical-JSON size of each stored block (total / M); the CSV also has the SQLite file growth, which is page-granular.
