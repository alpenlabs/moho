//! SSZ-encoded input provided to the runtime for computing a single state transition.
//!
//! The host writes a [`RuntimeInput`] and the guest reads it back as a [`RuntimeInputRef`].

use moho_types::MohoState;
use ssz::{DecodeError, SszDecoderBuilder, view::DecodeView};
use ssz_derive::Encode;

/// The input required to compute a single incremental state transition.
///
/// Contains the Moho-level pre-state, the SSZ-encoded inner state, and the
/// SSZ-encoded step input. The runtime reads its encoding as a [`RuntimeInputRef`].
#[derive(Clone, Debug, PartialEq, Eq, Encode)]
pub struct RuntimeInput {
    /// The [`MohoState`] before the transition. Contains the
    /// [`InnerStateCommitment`](moho_types::InnerStateCommitment) that
    /// `inner_pre_state` must match, along with the current predicate and
    /// export state.
    moho_pre_state: MohoState,

    /// SSZ-encoded inner state (`P::State`). The runtime verifies that its
    /// commitment matches `moho_pre_state.inner_state` before processing the
    /// transition.
    inner_pre_state: Vec<u8>,

    /// SSZ-encoded step input (`P::StepInput`) that drives the state
    /// transition.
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
}

/// A decoded [`RuntimeInput`] that borrows its byte fields.
///
/// The step input can be megabytes, and copying it costs guest cycles and memory. The runtime only
/// decodes the byte fields, so it does not need to own them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeInputRef<'a> {
    moho_pre_state: MohoState,
    inner_pre_state: &'a [u8],
    input_payload: &'a [u8],
}

impl<'a> RuntimeInputRef<'a> {
    pub fn new(
        moho_pre_state: MohoState,
        inner_pre_state: &'a [u8],
        input_payload: &'a [u8],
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
    pub fn inner_pre_state(&self) -> &'a [u8] {
        self.inner_pre_state
    }

    /// Returns the SSZ-encoded step input bytes.
    pub fn input_payload(&self) -> &'a [u8] {
        self.input_payload
    }

    /// Consumes self and returns the Moho pre-state.
    pub fn into_pre_state(self) -> MohoState {
        self.moho_pre_state
    }
}

/// Decodes the encoding of a [`RuntimeInput`].
impl<'a> DecodeView<'a> for RuntimeInputRef<'a> {
    fn from_ssz_bytes(bytes: &'a [u8]) -> Result<Self, DecodeError> {
        let mut builder = SszDecoderBuilder::new(bytes);
        builder.register_type::<MohoState>()?;
        builder.register_anonymous_variable_length_item()?;
        builder.register_anonymous_variable_length_item()?;
        let mut decoder = builder.build()?;
        Ok(Self {
            moho_pre_state: decoder.decode_next()?,
            inner_pre_state: decoder.decode_next_with(Ok)?,
            input_payload: decoder.decode_next_with(Ok)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use moho_types::{ExportState, InnerStateCommitment};
    use ssz::Encode;
    use strata_predicate::PredicateKey;

    use super::*;

    fn moho_state() -> MohoState {
        MohoState::new(
            InnerStateCommitment::from([7; 32]),
            PredicateKey::always_accept(),
            ExportState::new(vec![]).unwrap(),
        )
    }

    #[test]
    fn view_reads_the_encoded_fields() {
        for (state, payload) in [(vec![1, 2, 3], vec![4; 100]), (vec![], vec![])] {
            let bytes =
                RuntimeInput::new(moho_state(), state.clone(), payload.clone()).as_ssz_bytes();
            assert_eq!(
                RuntimeInputRef::from_ssz_bytes(&bytes).unwrap(),
                RuntimeInputRef::new(moho_state(), &state, &payload)
            );
        }
    }

    #[test]
    fn view_rejects_bad_offsets() {
        let mut bytes = RuntimeInput::new(moho_state(), vec![1], vec![2]).as_ssz_bytes();
        assert!(RuntimeInputRef::from_ssz_bytes(&bytes[..11]).is_err());
        // The offset of the last field points past the end.
        bytes[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(RuntimeInputRef::from_ssz_bytes(&bytes).is_err());
    }
}
