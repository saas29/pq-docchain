# Related work

Each linked source was opened and its claim checked against its abstract, landing page or text (see last line).

## Post-quantum signature standards

- NIST published FIPS 204 (ML-DSA, from CRYSTALS-Dilithium) and FIPS 205 (SLH-DSA, from SPHINCS+) on 13 Aug 2024 ([NIST approval notice](https://csrc.nist.gov/Projects/post-quantum-cryptography/pqc-standards)). Falcon is to follow as a draft FIPS 206, to be named FN-DSA ([NIST announcement](https://www.nist.gov/news-events/news/2024/08/nist-releases-first-3-finalized-post-quantum-encryption-standards)).

## Post-quantum signatures in blockchains

- Schemitt et al. benchmark ML-DSA/Dilithium, Falcon, SLH-DSA/SPHINCS+, Mayo and Cross against ECDSA (31,000+ runs, three environments), focusing on block verification, and conclude PQC can be adopted without prohibitive overhead. [arXiv 2510.09271](https://arxiv.org/abs/2510.09271)
- A single-node prototype with swappable signature schemes (Dilithium, Falcon, Hawk, with HAETAE analysed) compares them in a blockchain setting; code is on GitHub; experiments are single-node, without networking or consensus. [arXiv 2601.17785](https://arxiv.org/abs/2601.17785)
- Ahmed and Sisinni benchmark hybrid designs that keep ECDSA and add Dilithium, Falcon or SPHINCS+ for Ethereum signatures. [CEUR-WS Vol-4198](https://ceur-ws.org/Vol-4198/paper64.pdf)
- An embedded-systems evaluation finds Falcon-512 most suitable there, with XMSS a viable stateful alternative. [IACR ePrint 2024/1178](https://eprint.iacr.org/2024/1178.pdf)
- Surveys: [arXiv 2508.17071](https://arxiv.org/abs/2508.17071) reviews quantum threats to blockchains (Shor, Grover) and PQC options; [arXiv 2402.00922](https://arxiv.org/abs/2402.00922) reviews post-quantum cryptosystems and their use in blockchains.
- Deployed: Algorand has used Falcon-1024 in State Proofs since 2022, added a `falcon_verify` opcode in go-algorand 4.3.0, and in 2026 launched native Falcon-1024 accounts (v5.0.0). [Algorand](https://algorand.co/technology/post-quantum), [SoK, arXiv 2512.13333](https://arxiv.org/abs/2512.13333)
- Ethereum's plan replaces BLS validator signatures with the hash-based leanXMSS, adds PQ signature-verification precompiles, and uses account abstraction (EIP-8141) for signature agility. [ethereum.org roadmap](https://ethereum.org/en/roadmap/security/quantum-resistance/), [pq.ethereum.org](https://pq.ethereum.org/) (timeline lists three PQ devnets launched Dec 2026).

## Blockchain document and credential verification

- Blockcerts / MIT digital diplomas: a one-way hash of the diploma goes on the Bitcoin blockchain while the diploma itself stays off-chain; MIT piloted this in 2017 with 111 graduates. Verifiers upload the certificate URL or JSON file to a portal that checks it against the chain. [MIT News](https://news.mit.edu/index.php/2017/mit-debuts-secure-digital-diploma-using-bitcoin-blockchain-technology-1017), [MIT Registrar](https://registrar.mit.edu/transcripts-records/digital-diplomas/digital-diploma-verification)
- Batching hashes into a Merkle tree and anchoring only the root reduces per-credential cost. [arXiv 1910.04622](https://arxiv.org/abs/1910.04622)
- The same 2019 analysis shows Blockcerts validates the issuer through an unauthenticated online issuer profile, so an attacker can impersonate an issuer with a fake profile. A separate tree-based diploma design with smart contracts aims at issuer transparency. [arXiv 1910.04622](https://arxiv.org/abs/1910.04622), [arXiv 2109.11590](https://arxiv.org/abs/2109.11590), [overview: arXiv 2006.12665](https://arxiv.org/abs/2006.12665)

## How this project differs

pq-docchain is a learning/portfolio build, not novel research. The scheme comparison (ML-DSA vs ECDSA) repeats what the benchmark papers above already do at larger scale. Its only angle is combining a small end-to-end ledger (Proof-of-Authority, SQLite, REST verification API, tamper demo) with ML-DSA-44/65/87 benchmarks for a narrow document-hash use case such as transcripts. It omits Falcon and SPHINCS+, hybrid signing, networking and issuer-identity governance (the Blockcerts weakness), and anchors to its own ledger, not a public chain.

Sources checked 2026-12-10
