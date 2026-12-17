//! SSZ-encoded input provided to the runtime for computing a single state transition.

use moho_types::MohoState;
use ssz_derive::{Decode, Encode};

/// The input required to compute a single incremental state transition.
///
/// Contains the Moho-level pre-state, the SSZ-encoded inner state, and the
/// SSZ-encoded step input. The runtime deserializes these, runs the
/// [`MohoProgram`](moho_runtime_interface::MohoProgram) transition logic, and
/// produces a [`StepMohoAttestation`](moho_types::StepMohoAttestation).
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct RuntimeInput {
    /// The [`MohoState`] before the transition. Contains the
    /// [`InnerStateCommitment`](moho_types::InnerStateCommitment) that
    /// `inner_pre_state` must match, along with the current predicate and
    /// export state.
    moho_pre_state: MohoState,

    /// SSZ-encoded inner state (`P::State`). The runtime verifies that its
    /// commitment matches `moho_pre_state.inner_state` before processing the
    /// transition.
    #[ssz(with = "bytes_ssz")]
    inner_pre_state: Vec<u8>,

    /// SSZ-encoded step input (`P::StepInput`) that drives the state
    /// transition.
    #[ssz(with = "bytes_ssz")]
    input_payload: Vec<u8>,
}

impl RuntimeInput {
    pub fn new(
        moho_pre_state: MohoState,
        inner_pre_state: Vec<u8>,
        input_payload: Vec<u8>,
    ) -> Self {
        Self {
            moho_pre_state,
            inner_pre_state,
            input_payload,
        }
    }

    /// Returns a reference to the Moho pre-state.
    pub fn moho_pre_state(&self) -> &MohoState {
        &self.moho_pre_state
    }

    /// Returns the SSZ-encoded inner pre-state bytes.
    pub fn inner_pre_state(&self) -> &[u8] {
        &self.inner_pre_state
    }

    /// Returns the SSZ-encoded step input bytes.
    pub fn input_payload(&self) -> &[u8] {
        &self.input_payload
    }

    /// Consumes self and returns the Moho pre-state.
    pub fn into_pre_state(self) -> MohoState {
        self.moho_pre_state
    }
}

#[expect(unreachable_pub, reason = "used by ssz_derive field adapters")]
mod bytes_ssz {
    pub mod encode {
        use ssz::Encode;

        pub fn is_ssz_fixed_len() -> bool {
            <Vec<u8> as Encode>::is_ssz_fixed_len()
        }

        pub fn ssz_fixed_len() -> usize {
            <Vec<u8> as Encode>::ssz_fixed_len()
        }

        pub fn ssz_bytes_len(value: &Vec<u8>) -> usize {
            value.ssz_bytes_len()
        }

        pub fn ssz_append(value: &Vec<u8>, buf: &mut Vec<u8>) {
            value.ssz_append(buf);
        }
    }

    pub mod decode {
        use ssz::{Decode, DecodeError};

        pub fn is_ssz_fixed_len() -> bool {
            <Vec<u8> as Decode>::is_ssz_fixed_len()
        }

        pub fn ssz_fixed_len() -> usize {
            <Vec<u8> as Decode>::ssz_fixed_len()
        }

        pub fn from_ssz_bytes(bytes: &[u8]) -> Result<Vec<u8>, DecodeError> {
            Ok(bytes.to_vec())
        }
    }
}
