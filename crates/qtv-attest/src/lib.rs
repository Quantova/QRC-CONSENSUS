// Copyright 2026 Quantova Inc
// SPDX-License-Identifier: Apache-2.0 OR MIT
#![allow(clippy::too_many_arguments)]
#![allow(clippy::manual_is_multiple_of)]
#![allow(clippy::type_complexity)]

#[cfg(feature = "test-fixtures")]
pub mod aggregate;
pub mod attestation;
pub mod attester;
pub mod certificate;
pub mod committee;
pub mod equivocation;
pub mod params;
pub mod verify;

pub use attestation::{Attestation, ChainBinding};
pub use attester::{
    attest_key_admissible, epoch_registration_message, epoch_registration_verifies,
    justification_view, Attester, Justification, ValidatorId, VoteLock, EPOCH_REG_CONTEXT,
};
pub use certificate::{Certificate, Envelope};
pub use committee::{CommitteeCommitment, CommitteeDigest, MemberKey};
pub use equivocation::{equivocators, ConflictingCertificates, EquivocationProof};
pub use verify::{RejectReason, Verdict};

pub use qtv_bft::block::{Block, Height, Parent};
pub use qtv_sampler::beacon::Beacon;
