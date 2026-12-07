# QRC-CONSENSUS

QRC-CONSENSUS is QORUS, the consensus of Quantova, a sovereign post quantum Layer 1 built from scratch with no classical escape hatch anywhere. It is a committee based byzantine fault tolerant protocol that finalizes one block per height with a supermajority of post quantum attestations. By default every eligible validator sits on the committee, finality counts more than two thirds of their raw stake, and its finality certificate is a set of ML-DSA signatures a light client checks against a validator registry it already trusts. The one cryptographic dependency is Q-Crypto.

## What it is

Deterministic BFT finality. A block at a height is final when validators holding more than two thirds of the committee stake attest to it, and once final it never reverts. The library defaults to the full committee mode, in which every eligible validator is a member, the leader rotates by stake and the beacon is fixed. This is the mode the Quantova chain runs from its first block. The sampled modes described under qtv-sampler are kept as opt in research modes that no network uses, and a caller must name them explicitly. The protocol is one block per height with a single propose, vote, and finalize flow, and views drive leader rotation under partial synchrony rather than a separate prepare and commit ladder. Every attestation is a real ML-DSA-65 signature, and every hash is SHA-3 or SHAKE from the single crypto crate. There is no elliptic curve and no classical signature anywhere in the path.

## The crates

- **qtv-bft** is the stage one BFT core, a deterministic state machine whose transitions mirror the formal model action for action. A committee decides one block per height. The leader for a height and view is a deterministic rotation over the committee, an honest member attests with a signature and never signs two blocks at one height, and a certificate forms only when distinct verified attesters clear the two thirds plus one quorum. In this model machine, equivocation, one signer over two blocks at one height and one view, is detected and exposed as a slashable set, and an offline validator simply never attests and is never slashed. The production rules live in the chain, which applies the burn and ban and counts only block votes, never proposal, prevote or view change subjects. The equivocation helpers in qtv-attest follow the same rules.
- **qtv-sampler** draws the committee and the leader. Each bonded account commits, at registration and bound to its stake, the Merkle root of a tree of one time preimages, one leaf per slot. A draw for a slot is a deterministic SHAKE256 hash of the committed preimage, the beacon seed, and the slot, with no randomizer, so there is exactly one valid draw per account per slot and a second draw costs a second full bond at slashing risk. Selection is stake weighted against a committee budget, the target committee size, so the expected committee size tracks the budget rather than the validator count. The beacon is a hash of the previous seed, the slot, and the one revealed preimage of the previous committee with the lowest ticket, each preimage fixed by the revealer's committed tree, so no block a proposer chooses ever enters the seed. The one residual is a committee member that withholds its reveal, which moves the seed only while that reveal holds the lowest ticket, so a coalition chooses among at most its reveals that rank below every honest reveal rather than among every subset of its reveals, and closing it fully would need a verifiable delay function the sub second finality budget rules out. Finality counts the stake of every validator the sortition draws with certainty, revealed or not, so leaving honest validators out of a certificate cannot lower the bar. Leadership is a stake neutral exponential race, proven neutral under stake splitting rather than measured, and two attributable faults, a reused leaf position and a double draw, are provable from the committed root alone.
- **qtv-attest** is the attestation and finality certificate layer a light client verifies. An attestation binds the height, the slot, the full block, the sampler membership credential, and an ML-DSA signature, so the same key must both prove its sortition entitlement and sign. Aggregation admits a signature only when it matches the subject, comes from a committee member, verifies, and is entitled, and forms a certificate when distinct signers clear quorum. Verification takes the committee commitment from a trusted registry snapshot through verify_registered, and a commitment the caller supplies directly is only accepted through verify_with_trusted_commitment. Every rejection has a closed, typed reason.
- **qtv-sim** is a deterministic multi round simulator with the cryptography abstracted away, a list of voters and a fault mode per validator, used to exercise the round structure and the fault handling in isolation from the signing cost.

## Formal model

The stage one core has a machine checked TLA+ specification under `formal/`. `QorusBFT.tla` sets the quorum at more than two thirds and assumes fewer than one third byzantine, and the state machine in `qtv-bft` follows it transition for transition. TLC checks agreement, that no two conflicting blocks finalize at one height, along with validity, chain descent, that only byzantine validators are slashed, that offline validators are never slashed, and a temporal liveness property, that a stabilized network finalizes. The recorded safety run explored 419,840 distinct states to depth 20 under an equivocating byzantine leader with every invariant holding, and the liveness run explored 3,368 states with the temporal property holding. The liveness configuration models no byzantine validator, so it does not cover a byzantine leader that splits the honest votes at a height.

## Finality is flat in the validator count

Because the committee is a budget bounded sortition sample rather than the whole validator set, the work to finalize a block does not grow as validators join. The sampler tests assert this directly. A set grown a thousandfold, from five hundred to five hundred thousand accounts, finalizes with the same size committee, and a ten thousand account draw against a budget stays close to the budget and well below a tenth of the set. The finality benchmark sweeps committee sizes and shows aggregate and verify cost bounded by the budget, so the worst case finality cost is the budget row at any validator count.

The finality certificate that the chain checks carries the signatures directly, which trades bandwidth for full soundness on purpose.

## Cryptography and dependencies

The only cryptographic dependency is `qtv-crypto` from Q-Crypto, pinned by commit, and the crates use its ML-DSA signatures and its SHA-3 and SHAKE functions and nothing else. `deny.toml` bans classical cryptography from the whole dependency tree and restricts git sources to the Quantova organization. There is no STARK prover in the build. An earlier stage two STARK certificate was removed in favor of the single signature certificate.

## Build and test

```
cargo test
cargo run --release --example finality_bench -p qtv-attest
cargo deny check
```

The suites cover safety, liveness, offline tolerance, attestation, and determinism in the core, the budget, the budget of one draw, scaling, leadership and its neutrality proof, eligibility, exclusion, and the attributable faults in the sampler, and membership, rejection, and conformance against the old grindable draw in the attestation layer. The formal model checks with TLC against the committed configurations under `formal/`.

## Where it sits in the stack

QORUS is a consensus library. Quantova-Chain composes qtv-bft, qtv-sampler, and qtv-attest into its node, pinned by commit, and supplies the networking, the state, and the economics that this repository defers to the chain. The signatures and hashes come from Q-Crypto.

## Status

At testnet. The stage one core, the one time sortition sampler, and the single signature finality certificate are complete and wired into the chain. The removed STARK stage is history.

## License

Dual licensed under Apache 2.0 and MIT. See `LICENSE-APACHE` and `LICENSE-MIT`.

## Security

The Quantova stack has been independently audited by [NioLabs](https://niolabs.io), and the Quantova cryptography and chain are covered by a live public bug bounty with [HackenProof](https://hackenproof.com/programs/quantova) where independent security researchers continue to test the code for rewards. The chain is at testnet.
