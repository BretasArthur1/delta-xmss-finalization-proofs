# Gap-Tolerant Delta Encoding of XMSS Authentication Paths, with an Application to Post-Quantum Alpenglow

Arthur Bretas Oliveira

## Abstract

Hash-based signatures such as XMSS attach an authentication path of `h` hash values to every signature, and when one signer produces signatures in a row most of that path repeats. Delta-XMSS sends only the nodes that changed, about two per signature, and the receiver patches the path it kept. The scheme works only while the receiver sees every signature in order: after one lost message, no later path can be rebuilt. It also sends, in each delta, a node the receiver has just computed for itself. We describe an encoding that drops both restrictions. A delta may be taken against any earlier index, so a receiver that missed some signatures gets a longer delta, growing with the logarithm of the gap. Leaving out the redundant node halves the average for consecutive signatures, from two nodes to one, and every other signature then needs no path bytes at all. Each delta states the index it was taken against, so the sender tracks nothing about its receivers, and a receiver that cannot use one asks for a full path. Verification is untouched: the receiver rebuilds the complete path and checks it against the public key, as in Delta-XMSS. Our motivating case is post-quantum Alpenglow, the hash-based variant of Solana's consensus protocol, where proving finality to an outside client costs a 456-byte path for every 24-byte vote signature and no proof format has been defined. We report preliminary byte counts from a simulator, for XMSS and for the Alpenglow tree, with and without message loss.

## 1. Introduction

Hash-based signatures are the conservative route to post-quantum security, since their security rests on a hash function alone, and XMSS [2] is the standardized stateful scheme of this kind. The price is size. Besides the one-time signature itself, every XMSS signature carries an authentication path, one hash value for each level of the signer's Merkle tree, so that the receiver can recompute the root. When a signer produces signatures one after another, most of that path is the same from one signature to the next.

Delta-XMSS [3] takes advantage of this. The signer sends only the nodes that differ from the previous path, and the receiver, who kept that path, patches it. Going from index `idx` to `idx+1` changes `ν(idx)+1` of the `h` nodes, where `ν` counts the trailing one bits of `idx`, and that comes to two nodes on average however tall the tree is.

Two things about the published scheme caught our attention. The first is one its authors point out themselves: a delta exists only between `idx` and `idx+1`, so a receiver that misses a single signature can no longer rebuild any path that follows. The second is easier to overlook. The topmost node of every delta is one the receiver computed itself a moment earlier, on its way up the tree while verifying the previous signature. It already has that node, and sending it again is wasted.

This paper removes both restrictions. We define a delta from any index `a` to any later index `b`. Its length is set by the highest bit in which `a` and `b` differ, and for two indices a distance `g` apart that is about `log2 g` on average, so missing a few signatures costs a few extra nodes. Dropping the node the receiver already has leaves `ν(idx)` nodes for consecutive signatures: one on average, and none at all whenever `idx` is even. Each delta also carries the index it was taken against. That one field is what lets the sender stay stateless, because a receiver can tell on its own whether it can use a delta and, if it cannot, ask for a full path. And since the encoding never refers to a particular signer, a receiver that follows many signers just keeps one cached path for each public key.

Verification stays exactly as it was. As in Delta-XMSS, the receiver rebuilds the complete path and runs the ordinary check against the public key. We were careful to keep it that way. The cached path is only ever an input to that rebuilding, so if it is stale or corrupted the worst that can happen is a rejected signature.

We came to the problem from Alpenglow, the consensus protocol Anza designed for Solana [1]. Version 1.2 of its white paper adds a post-quantum adaptation, which the authors call Quantumglow and we will call post-quantum Alpenglow, in which aggregate BLS signatures give way to Ax, a one-time hash-based scheme in the XMSS family. Inside consensus the authentication paths disappear, because validators hand each other all of their one-time public keys before every epoch. A light client or a bridge has none of those keys. To convince it that a block is final, someone has to send the votes and, with each one, a path to the validator's root on chain. The white paper says as much in one paragraph and leaves the format open. The numbers are lopsided: a path is 456 bytes (19 levels of 24 bytes), and the signature on a finalization vote is 24. This is also a setting Delta-XMSS was not built for. The same validators do sign slot after slot, but one proof mixes votes from dozens of them, and any given validator may be absent from any given proof.

This paper makes four contributions.

- A delta encoding of authentication paths between any two indices of a Merkle signature tree, with a proof that the receiver rebuilds the correct path. For consecutive indices it sends `ν(idx)` nodes, one fewer than Delta-XMSS (Section 4).
- A protocol around the encoding in which the sender is stateless, a receiver that cannot decode has a defined way to recover, and many signers are handled with one cache per public key. Verification still ends at the public key, so security reduces to that of the underlying scheme (Section 4).
- A cost model for external finalization proofs in post-quantum Alpenglow as the white paper specifies them, showing that authentication paths are most of the proof (Section 2.3).
- A preliminary evaluation by simulation, for XMSS and for the Alpenglow tree, with and without message loss. An implementation and a rerun of the Delta-XMSS benchmark are still to come (Section 5).

## 2. Background

### 2.1 XMSS

XMSS [2] is built from two pieces. The first is WOTS+, a one-time signature scheme: a key pair that can safely sign exactly one message. The second is a binary Merkle tree of height `h` whose `2^h` leaves are WOTS+ public keys. The root of that tree, together with a public seed, is the XMSS public key, and it vouches for every leaf beneath it. Because a leaf may be used only once, the signer has to remember which leaves are spent. It does so with a counter `idx`, and this is what makes the scheme stateful.

To sign, the signer uses leaf `idx` and sends four things: the index, a randomization value, the WOTS+ signature, and the authentication path of that leaf. The verifier recovers the leaf from the WOTS+ signature and the message, hashes upward using the path, and accepts if it arrives at the root. In XMSS-SHA2_10_256, with `h=10` and 32-byte hashes, this adds up to 2,500 bytes: 4 for the index, 32 for the randomization, 2,144 for WOTS+ and 320 for the path. Only the last term depends on the height, so a taller tree gives the path a larger share. At `h=20` it is 640 bytes.

### 2.2 Delta-XMSS

The starting point of Delta-XMSS [3] is that the paths of leaves `idx` and `idx+1` agree everywhere except at levels `0` through `ν(idx)`, where `ν(idx)` is the number of trailing ones in the binary form of `idx`. So the receiver keeps the last path it saw, the sender transmits just the `ν(idx)+1` nodes that differ, and the receiver overwrites those positions. For half of all indices `ν` is zero and a single node is enough, and averaged over all indices it is two. The authors measure encoding and decoding at about 80 CPU cycles or fewer in the common cases, against a median of about 5.7 million cycles for signing, and find that the whole XMSS-SHA2_10_256 signature shrinks by roughly 10% on average. Security is not affected, since the receiver ends up with an ordinary path and verifies it in the ordinary way.

The authors are also clear about what the scheme does not do. Signing has to be strictly sequential. If the signer skips an index, or a delta is lost in transit, the receiver falls out of step and cannot rebuild any later path. And a receiver that was stateless in standard XMSS now has to keep a path around. To these we add an observation of our own, made precise in Section 4: the highest node in each delta is one the receiver has already computed.

### 2.3 Post-quantum Alpenglow and external finalization proofs

In post-quantum Alpenglow [1] every validator signs with Ax, a one-time scheme built on a Winternitz variant with 24-byte hashes. An ordinary Ax signature is 952 bytes at the recommended parameters. Some votes, though, say nothing beyond their type and slot (finalization and skip votes are the main examples), and for those the validator just reveals a 24-byte value that it committed to in advance. Each slot gets 13 leaves, 9 one-time keys and 4 of these commitments, and an epoch has 18,000 slots. The tree therefore has 15 levels across the slots and 4 within a slot, 19 altogether, and its root goes on chain before the epoch begins. One detail matters for us later: a leaf is identified by its slot and message type, so the leaves a validator actually uses are not consecutive.

Among themselves validators never send a path. Before the epoch each one ships all `13 · 18,000` leaves to every other validator, 5.36 MB in total, and the recipients check them against the root.

Third parties get no such delivery. The white paper observes that finality can be proved to them with the votes themselves, in one of three combinations: notarization votes from 80% of the stake; notarization and finalization votes from 60% each; or, in what it calls a somewhat more compact form, notarization approvals from 20% together with finalization votes from 60%. Since only the roots are on chain, every signature in such a proof has to come with its one-time public key and a path to the root. No format is given.

To see what that costs, we count a signature and a path for each vote. (We charge nothing for the one-time public key, on the assumption that a verifier recomputes it from the signature.) A path is `19 · 24 = 456` bytes, so a finalization vote comes to `24 + 456 = 480` bytes and a notarization approval to `952 + 456 = 1,408`. How many votes a proof needs is a question about stake, since the cheapest proof takes the largest validators first. On 27 November 2026 Solana mainnet had 654 voting validators; the 8 largest held 21.7% of the stake and the 58 largest held 60.1%. A compact proof for one slot then weighs `8 · 1,408 + 58 · 480 = 39,104` bytes, and `66 · 456 = 30,096` of those, 77%, are paths. With a block every 200 ms that is 1.56 Mbit/s for a client that follows the chain. It is also the best case, because whenever a large validator's vote is unavailable several smaller ones have to stand in for it.

## 3. Related Work

That neighbouring authentication paths overlap is not a new observation, but it has mostly been used to help the signer. Szydlo [4] and later the BDS algorithm [5] let a signer produce each path from the previous one with little work and memory: the left-hand nodes of the next path are already at hand, and the right-hand ones are computed a little at a time, ahead of need. Lemma 1 is the same fact seen from the receiver's side. What these algorithms leave alone is the wire, where every signature still carries its full path.

Wong and Lam [6] looked at the receiving end, in a different setting. They sign a whole block of packets with one signature over a Merkle tree, send each packet with its path, and have the verifier remember the nodes it has already checked so that no node is hashed twice. That saves computation while the paths travel in full. It is the idea behind the early-stopping variant in Section 4, which we describe and then set aside.

Loss is the subject of a separate literature on authenticating streams. In EMSS [7] each packet carries the hashes of several earlier packets, so that enough links survive for the chain to reach a signed packet, and other schemes spread the authentication data over packets with an erasure code [8]. Our mode without feedback is after the same thing, but it finds its redundancy inside the tree. Taking the delta against an older index costs, in our simulations, about one extra node each time the tolerated run of losses doubles.

Closest in spirit are two recent proposals that shorten Merkle proofs by ending them at a node the verifier already trusts. Merkle Tree Ladder mode [9] has the signer sign a small set of subtree roots, a ladder, and then sends condensed signatures that stop at a rung; a verifier missing the rung asks for the signed ladder. Merkle Tree Certificates [10] do something similar for TLS: the relying party holds recent tree heads, and a certificate is an inclusion proof to one of them, with a conventional certificate as the fallback. We borrow their recovery rule, a short proof first and a longer one on a miss. Where we part ways is that their verifiers compare against a stored value, and ours rebuilds the path and goes back to the public key every time.

Finally, compact certificates [11] attack the size of a quorum proof from the other direction, by revealing only a stake-weighted sample of the signatures. That cuts how many signatures a proof holds, whereas we cut what each one carries, and we see no obstacle to doing both. The Alpenglow white paper does not sample, and its external proofs contain every vote of the quorum [1].

## 4. Gap-Tolerant Delta Encoding

### 4.1 Notation

Consider a Merkle tree of height `h` with leaves `0, …, 2^h − 1`. Level 0 holds the leaves and level `h` the root. For a leaf `x` and a level `j`:

- `anc_j(x)` is the node at level `j` with index `⌊x / 2^j⌋`.
- `sib_j(x)` is the node at level `j` with index `⌊x / 2^j⌋ XOR 1`.

So `anc_0(x)` is the leaf itself, `anc_h(x)` is the root, and the authentication path of `x` is `A_x = (sib_0(x), …, sib_{h−1}(x))`. Standard verification starts from the leaf and uses `A_x` to compute `anc_1(x), …, anc_h(x)`, then compares the last one with the public key.

**Definition 1.** For two leaves `a ≠ b`, let `d(a, b)` be the bit length of `a XOR b`. Equivalently, `d(a, b)` is the smallest `d` such that `⌊a / 2^d⌋ = ⌊b / 2^d⌋`.

### 4.2 What two paths share

**Lemma 1.** Let `a ≠ b` and `d = d(a, b)`. Then

1. `sib_j(b) = sib_j(a)` for every `j ≥ d`, and
2. `sib_{d−1}(b) = anc_{d−1}(a)`.

*Proof.* For `j ≥ d` we have `⌊a / 2^j⌋ = ⌊b / 2^j⌋`, so both siblings are the same node. For the second claim, the indices `⌊a / 2^{d−1}⌋` and `⌊b / 2^{d−1}⌋` are different, because `d` is the smallest level where they agree, and they have the same parent, because they agree at level `d`. Two different nodes with the same parent are siblings. ∎

So the path of `b` splits into three parts when the receiver knows the path of `a`. The top part, levels `d` and above, is copied from `A_a`. The node at level `d − 1` is one the receiver computed while verifying `a`. Only levels 0 to `d − 2` are new.

### 4.3 Encoding and decoding

*Receiver state.* After it verifies a signature with index `a`, the receiver stores, for that public key, the index `a`, the path `A_a` and the nodes `anc_0(a), …, anc_{h−1}(a)` it computed. This is `2h` nodes. It replaces the state only after a signature verifies.

*Encode.* To send the path of `b` against a base `a`, the sender transmits the base index and the first `d(a, b) − 1` nodes of `A_b`:

`Δ(a→b) = (a, sib_0(b), …, sib_{d(a,b)−2}(b))`

The delta is a prefix of the ordinary path, so the sender needs nothing beyond what it already has to sign.

*Decode.* A receiver holding index `a'` computes `d' = d(a', b)` and rebuilds `A_b` from three parts:

| Levels | Nodes | Source |
|---|---|---|
| 0 to `d' − 2` | `sib_0(b), …, sib_{d'−2}(b)` | the delta |
| `d' − 1` | `anc_{d'−1}(a')` | its state |
| `d'` to `h − 1` | `sib_{d'}(a'), …, sib_{h−1}(a')` | its state |

It then runs standard verification with this path.

*An example.* Take `h=3` and suppose the receiver last verified leaf `a=5` (binary 101) and now receives a signature under leaf `b=6` (binary 110). The two differ in their two lowest bits, so `d=2` and the delta holds a single node, `sib_0(6)`, which is leaf 7. The receiver already has the other two nodes of `A_6`. The one at level 1 is `anc_1(5)`, the parent of leaves 4 and 5, which it computed while verifying leaf 5. The one at level 2 is `sib_2(5)`, the root of the left half of the tree, which is the top entry of the path it stored. Delta-XMSS would send two nodes here: leaf 7 and the parent of leaves 4 and 5.

The receiver does not have to hold the base itself.

**Lemma 2.** If `a ≤ a' < b`, then `d(a', b) ≤ d(a, b)`.

*Proof.* Let `d = d(a, b)`. Since `x ↦ ⌊x / 2^d⌋` is monotone, `⌊a / 2^d⌋ ≤ ⌊a' / 2^d⌋ ≤ ⌊b / 2^d⌋`, and the two ends are equal. So `a'` and `b` agree at level `d`. ∎

**Theorem 1 (Correctness).** Let `a ≤ a' < b`. A receiver whose state is that of `a'`, given `Δ(a→b)`, rebuilds exactly `A_b`.

*Proof.* By Lemma 2 the delta holds at least `d' − 1` nodes, so levels 0 to `d' − 2` are available. By Lemma 1 applied to `a'` and `b`, the node at level `d' − 1` is `anc_{d'−1}(a')` and the nodes at levels `d'` and above are those of `A_{a'}`. ∎

### 4.4 Size of a delta

For consecutive indices, `d(a, a+1) = ν(a) + 1`, where `ν(a)` counts the trailing one bits of `a`. The delta therefore has `ν(a)` nodes, against `ν(a) + 1` in Delta-XMSS. Over uniformly random `a` the mean of `ν(a)` is 1, and `ν(a) = 0` for every even `a`, so every other signature carries no path nodes.

For a gap `g = b − a`, the two indices differ above bit `m` only if adding `g` carries across a multiple of `2^m`, which for uniform `a` has probability at most `g / 2^m`. Summing over `m` gives

`E[d(a, a+g)] ≤ ⌈log2 g⌉ + 2`

so the delta grows with the logarithm of the gap. The worst case is `h − 1` nodes, when `a` and `b` lie in different halves of the tree.

### 4.5 Protocol

The first signature a receiver sees carries a full path. After that there are two modes.

*With feedback.* The receiver states the index it holds, and the sender encodes against it. This fits request and response channels.

*Without feedback.* The sender encodes each signature against the index it signed `k` signatures earlier. By Theorem 1, any receiver that verified at least one of the last `k` signatures can decode. A larger `k` tolerates longer runs of loss and costs longer deltas.

In both modes the delta names its base. A receiver that holds an index older than the base, or none, cannot decode and requests a full path. The sender keeps no state per receiver. A receiver that follows several signers keeps one state per public key.

### 4.6 Security

The receiver verifies the rebuilt path with the unmodified verification algorithm, against the same public key. If it accepts, the standard verifier accepts the same signature with the same path, so a forgery against our scheme is a forgery against the underlying one. The delta is a prefix of a path that standard XMSS sends in full, so it reveals nothing new. This is the argument Delta-XMSS gives [3], and it carries over because we change only what travels.

The receiver's state is an input to rebuilding and is not trusted. If it is wrong, the rebuilt path leads to a wrong root and the signature is rejected.

*A variant we do not use.* The receiver could stop hashing at level `d' − 1` and compare its result with the stored `sib_{d'−1}(a')`, saving `h − d' + 1` hash evaluations. The stored nodes then become trusted values, and soundness depends on how they are stored and looked up: each must be bound to its public key, level and index, and only nodes from accepted signatures may be kept. We keep the full verification.

## 5. Evaluation

### 5.1 Setup

What follows is preliminary. We have not yet built the implementation, so the numbers come from a small counting simulator, `experiments/sim.py`. For bytes this loses nothing. How many path nodes an encoding sends is determined by the leaf indices and by which messages arrive, and the simulator counts exactly that without producing a single signature. To make sure it counts the right thing, each run begins by exercising the decoding rule on a real SHA-256 tree: it rebuilds the path for every combination of base, receiver state and target, and checks the result against the root. What a simulator cannot tell us is CPU cost.

The model is simple. A signer emits signatures in index order, and each message is lost independently with probability 0, 1%, 5% or 10%. Only the first message, which carries a full path, always arrives. We compare four strategies:

- *Full path.* Every signature carries `h` nodes.
- *Delta-XMSS.* Each signature carries the changed nodes. A receiver that missed the previous signature cannot decode. The paper does not say how it recovers; we assume it requests a full path, which is the reading most favourable to the scheme.
- *Ours, with feedback.* The receiver states the index it holds and the sender encodes against it.
- *Ours, without feedback.* The sender encodes every delta against the index `k` signatures back, for `k` of 2, 4 and 8. A receiver holding any index from there on can decode, and otherwise requests a full path.

The quantity we report is path bytes per signature sent, counting any full path that had to be resent, along with the number of such recoveries per 1,000 signatures. We ran three scenarios: all of XMSS-SHA2_10_256, the first 20,000 indices of XMSS-SHA2_20_256, and a single validator's votes of one type across one epoch of the Ax tree (`h=19`, 24-byte nodes, 18,000 slots). Runs with loss are averaged over 200, 10 and 10 trials respectively.

### 5.2 Preliminary results

Mean path bytes per signature, and recoveries per 1,000 signatures (counting simulator):

| Strategy | XMSS h=10, 0% loss | 5% loss | 10% loss | Recoveries at 10% | Ax tree, 0% loss | 10% loss |
|---|---|---|---|---|---|---|
| Full path | 320.0 | 320.0 | 320.0 | 0 | 456.0 | 456.0 |
| Delta-XMSS | 63.9 | 79.0 | 92.5 | 89.1 | 144.0 | 184.7 |
| Ours, with feedback | 32.0 | 33.6 | 35.3 | 0 | 120.0 | 122.5 |
| Ours, k = 2 | 63.6 | 64.4 | 66.5 | 9.0 | 144.0 | 148.1 |
| Ours, k = 4 | 95.0 | 95.0 | 95.0 | 0.1 | 168.0 | 168.0 |
| Ours, k = 8 | 125.9 | 125.9 | 125.9 | 0 | 191.9 | 191.9 |

The table has the means. With no loss the two delta schemes behave as the analysis predicts: Delta-XMSS sends two nodes per signature and ours sends one. They separate once messages start to go missing. At 10% loss Delta-XMSS has drifted up to 92.5 bytes per signature and needs a full path 89 times in every 1,000 signatures, while our encoding with feedback sits at 35.3 bytes and never needs one. Without feedback the picture is a trade: every doubling of `k` adds one node to each signature, and by `k=4` recoveries have all but vanished even at 10% loss. The Ax tree is less kind to us. There the improvement over Delta-XMSS is 120 bytes against 144, because four levels of every path are new in each slot and an encoding of this kind has to send them. We have not yet looked at bursty loss, at erasure coding over deltas, or at a full Alpenglow proof with many validators.

### 5.3 XMSS benchmark

*To write: same setting as Delta-XMSS: bytes per signature, receiver hashes, encode and decode cycles; then with message loss.*

### 5.4 Alpenglow finalization proofs

*To write: bytes per proof and per second against full paths, real stake distribution, validators missing from proofs.*

## 6. Discussion and Limitations

The first thing to say is that our evaluation is thin. The figures in Section 5 are counts from a model. They are exact for path bytes under the model's assumptions, but they say nothing about CPU cost, they assume losses are independent when real channels lose packets in bursts, and they follow one signer at a time.

The encoding is not free for the receiver. It keeps `2h` nodes per public key, twice what Delta-XMSS keeps, where a standard XMSS verifier keeps nothing. On the Ax tree that is 912 bytes for each validator and vote type, or about 60 KB for the 66 votes of a compact proof. We think that is acceptable for a client, but it is state all the same.

Feedback turns out to matter a great deal. A receiver that can tell the sender what it holds never needs a second full path. One that cannot depends on the sender having chosen `k` well, and a run of `k` or more lost signatures leaves it stranded until it gets a full path some other way. Bursty channels will produce such runs more often than our simulations did. Erasure coding across deltas is the obvious competitor for this job, and we have not yet put the two side by side.

It is also worth being plain about the size of the prize. Only the path shrinks, and in XMSS the path is the small part: 12.8% of an XMSS-SHA2_10_256 signature, with WOTS+ taking most of the rest, so that is the ceiling for any path encoding there. How much of the path can go depends in turn on how close together consecutive leaves are. A validator's next vote of the same type in the Ax tree is 16 leaves away, which makes four levels of every path new and puts the mean delta at five nodes where adjacent leaves would give one. Ordering the tree with message types above slots would make those votes adjacent. That, however, changes what the on-chain root commits to, so it would have to be a change to the protocol itself.

Finally, our encoding changes only how paths travel. Everything else about an Alpenglow external proof is as the white paper has it, including two things we do not address. A client has to learn each validator's root for every new epoch from somewhere it trusts. And the compact proof stands on notarization approvals from 20% of the stake, which in our snapshot means the 8 largest validators.

## 7. Conclusion

*To write.*

## References

1. Quentin Kniep, Jakub Sliwinski, Roger Wattenhofer. *Solana Alpenglow Consensus: Increased Bandwidth, Reduced Latency.* White Paper v1.2, Anza, July 2026.
2. Andreas Hülsing, Denis Butin, Stefan-Lukas Gazdag, Joost Rijneveld, Aziz Mohaisen. *XMSS: eXtended Merkle Signature Scheme.* RFC 8391, 2018.
3. Antônio Augusto Tavares Ribeiro André, Routo Terada, Victor Takashi Hayashi, Bryan Kano Ferreira. *Delta-XMSS: Incremental State Optimization for Post-Quantum Hash-Based Signatures.* SBSeg 2026.
4. Michael Szydlo. *Merkle Tree Traversal in Log Space and Time.* EUROCRYPT 2004.
5. Johannes Buchmann, Erik Dahmen, Michael Schneider. *Merkle Tree Traversal Revisited.* PQCrypto 2008.
6. Chung Kei Wong, Simon S. Lam. *Digital Signatures for Flows and Multicasts.* IEEE/ACM Transactions on Networking 7(4), 1999.
7. Adrian Perrig, Ran Canetti, J. D. Tygar, Dawn Song. *Efficient Authentication and Signing of Multicast Streams over Lossy Channels.* IEEE Symposium on Security and Privacy, 2000.
8. Jung Min Park, Edwin K. P. Chong, Howard Jay Siegel. *Efficient Multicast Stream Authentication Using Erasure Codes.* ACM Transactions on Information and System Security 6(2), 2003.
9. Andrew Fregly, Joseph Harvey, Burton S. Kaliski Jr., Swapneel Sheth. *Merkle Tree Ladder Mode: Reducing the Size Impact of NIST PQC Signature Algorithms in Practice.* CT-RSA 2023.
10. David Benjamin, Devon O'Brien, Bas Westerbaan, and others. *Merkle Tree Certificates.* IETF Internet-Draft draft-ietf-plants-merkle-tree-certs, work in progress.
11. Silvio Micali, Leonid Reyzin, Georgios Vlachos, Riad S. Wahby, Nickolai Zeldovich. *Compact Certificates of Collective Knowledge.* IEEE Symposium on Security and Privacy, 2021.
