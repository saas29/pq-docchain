| Scheme | Backend | keygen ms | sign ms | verify ms | pk B | sig B | ledger B/block | block validation ms |
|---|---|---|---|---|---|---|---|---|
| ML-DSA-44 | dilithium-py | 4.64 ± 0.22 | 36.67 ± 27.54 | 12.05 ± 3.38 | 1312 | 2420 | 7974 | 10.96 |
| ML-DSA-65 | dilithium-py | 14.41 ± 3.07 | 90.14 ± 73.49 | 18.44 ± 5.41 | 1952 | 3309 | 11032 | 17.01 |
| ML-DSA-87 | dilithium-py | 25.07 ± 6.96 | 102.71 ± 64.65 | 27.32 ± 7.65 | 2592 | 4627 | 14948 | 21.87 |
| ECDSA-P256 | cryptography | 0.06 ± 0.03 | 0.08 ± 0.04 | 0.11 ± 0.01 | 65 | 72 | 782 | 0.15 |

N=100 trials per primitive, M=200 blocks (1 tx each). Python 3.11.9, Intel64 Family 6 Model 154 Stepping 4, GenuineIntel. Times are mean ± population stdev. Ledger B/block = canonical-JSON size of each stored block (total / M); the CSV also has the SQLite file growth, which is page-granular.
