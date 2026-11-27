# Applying Delta-XMSS to Finalization Proofs in Solana's Post-Quantum Alpenglow

Arthur Bretas Oliveira

## Abstract

Alpenglow, the consensus protocol designed for Solana, has a post-quantum adaptation that replaces aggregate BLS signatures with one-time hash-based signatures. Each validator commits to a Merkle tree of one-time keys per epoch and registers only the root on chain. Validators exchange all of their one-time public keys before the epoch, so votes inside consensus carry no Merkle authentication path. Clients outside consensus do not hold those keys. A proof that a block is final must therefore carry, for every signature, the one-time public key and a 456-byte path to the on-chain root. That path is 19 times larger than the 24-byte signature on a finalization vote, and the white paper defines no format for such proofs. These proofs are repetitive: the same validators sign slot after slot, and consecutive paths from one validator share most of their nodes. Delta-XMSS uses the same redundancy in ordinary XMSS by sending only the nodes that changed. We adapt its delta encoding to the post-quantum Alpenglow tree, where leaves are addressed by slot and message type, proofs carry many signers, and signers can be missing. We prove that a verifier accepts a delta-encoded proof exactly when it accepts the full one, and we measure proof size and verifier work against full paths under the current Solana stake distribution.

## 1. Introduction

Alpenglow is the consensus protocol that Anza designed for Solana [1]. Its votes and certificates use elliptic-curve signatures, which a quantum adversary can break. Version 1.2 of the white paper adds a post-quantum adaptation, which its authors call Quantumglow. In it Ax, a one-time hash-based scheme in the XMSS family [2], replaces aggregate BLS signatures. Each validator builds one Merkle tree of one-time keys per epoch and registers only its root on chain. We refer to this adaptation as post-quantum Alpenglow.

Validators avoid the cost of Merkle paths among themselves. Before an epoch starts, each validator sends all of its one-time public keys to the others, so a vote travels without an authentication path. A party outside consensus, such as a light client or a bridge, never receives those keys. To show it that a block is final, someone has to send the votes together with, for each signature, the one-time public key and its authentication path to the on-chain root. The white paper states this requirement in a single paragraph and defines no format for it [1].

Paths are most of that proof. An Ax hash is 24 bytes and the tree has 19 levels, so each path is 456 bytes. The signature on a finalization vote is one 24-byte value, 19 times smaller than the path that authenticates it. With a block time of 200 ms, a client that follows the chain receives these paths for every signer in every proof, five times per second.

Delta-XMSS [3] removes this kind of redundancy in ordinary XMSS. Consecutive signatures from one signer share most of their authentication path, so the signer sends only the nodes that changed and the receiver rebuilds the rest from the path it already holds. For signature index `idx` that is `ν(idx) + 1` nodes instead of `h`, where `ν` counts the trailing one bits of `idx`: two nodes on average.

External finalization proofs look like the same setting. The same validators sign slot after slot, and each one's leaves move forward through a tree that stays fixed for the epoch. A client that follows the chain can keep the paths it has already verified. Our hypothesis is that a delta encoding of authentication paths removes most of the path bytes from these proofs. We test it in Section 5.

Delta-XMSS cannot be applied as published. It assumes a single signer whose index advances by one and whose messages all arrive in order. In post-quantum Alpenglow a leaf is addressed by slot and message type, one proof carries votes from many validators, and a validator may be missing from any given proof. We adapt the encoding to these conditions and measure what it saves.

Our contributions are:

- A cost model for external finalization proofs in post-quantum Alpenglow as specified. It shows that authentication paths make up most of the proof (Section 2.3).
- A delta encoding of authentication paths for the Ax tree that handles leaves addressed by slot and message type, many signers per proof, and signers missing from a proof. We prove that a verifier accepts a delta-encoded proof exactly when it would accept the same proof with full paths (Section 4).
- An implementation, and a comparison of proof size and verifier hash count against full paths under the current Solana stake distribution (Section 5).

## 2. Background

### 2.1 XMSS

_To write: WOTS+, Merkle tree, signature layout [2]._

### 2.2 Delta-XMSS

_To write: `ν(idx)` = trailing ones of `idx`; `(ν + 1) · n` bytes per delta._

### 2.3 Post-quantum Alpenglow and external finalization proofs

_To write: the Ax tree (15 slot levels over 4 message-type levels, 24-byte hashes), leaf pre-sharing among validators, what an external proof must carry, and the cost model: bytes per proof split into signatures and paths._

## 3. Related Work

_To write._

## 4. Proposed Optimization

_To write: definitions, algorithm, correctness lemma, security argument._

## 5. Evaluation

### 5.1 Setup

_To write: hardware, compiler, parameter sets._

### 5.2 Results

_To write: bytes per signature, receiver hashes, encode and decode cycles._

## 6. Discussion and Limitations

_To write._

## 7. Conclusion

_To write._

## References

1. Quentin Kniep, Jakub Sliwinski, Roger Wattenhofer. _Solana Alpenglow Consensus: Increased Bandwidth, Reduced Latency._ White Paper v1.2, Anza, July 2026.
2. Andreas Hülsing, Denis Butin, Stefan-Lukas Gazdag, Joost Rijneveld, Aziz Mohaisen. _XMSS: eXtended Merkle Signature Scheme._ RFC 8391, 2018.
3. Antônio Augusto Tavares Ribeiro André, Routo Terada, Victor Takashi Hayashi, Bryan Kano Ferreira. _Delta-XMSS: Incremental State Optimization for Post-Quantum Hash-Based Signatures._ SBSeg 2026.
