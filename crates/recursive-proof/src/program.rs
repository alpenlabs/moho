use moho_types::{RecursiveMohoProof, StepMohoProof};
use strata_predicate::{PredicateKey, PredicateTypeId};
use zkaleido::{AggregationInput, ZkVmInputError, ZkVmProgram, ZkVmResult};
use zkaleido_native_adapter::NativeHost;

use crate::{MohoRecursiveInput, MohoRecursiveOutput, process_recursive_moho_proof};

/// Host-side input for proving the Moho program.
///
/// Proofs checked under an [`PredicateTypeId::Sp1Compressed`] predicate are verified by SP1's
/// recursion as deferred proofs, not from the bytes in [`MohoRecursiveInput`]. Each of them is
/// supplied here as an [`AggregationInput`] carrying its receipt and the full SP1 verifying key,
/// and its witness bytes are dropped from the guest input.
#[derive(Debug, Clone)]
pub struct MohoProgramInput {
    input: MohoRecursiveInput,
    step_proof: Option<AggregationInput>,
    prev_proof: Option<AggregationInput>,
}

impl MohoProgramInput {
    /// Creates a [`MohoProgramInput`].
    ///
    /// `step_proof` is required when the step predicate is `Sp1Compressed`, and `prev_proof` when
    /// a previous recursive proof is present and the Moho predicate is `Sp1Compressed`. Both must
    /// be `None` otherwise.
    pub fn new(
        input: MohoRecursiveInput,
        step_proof: Option<AggregationInput>,
        prev_proof: Option<AggregationInput>,
    ) -> Self {
        Self {
            input,
            step_proof,
            prev_proof,
        }
    }

    /// Returns the guest input.
    pub fn input(&self) -> &MohoRecursiveInput {
        &self.input
    }

    /// The guest input with deferred witnesses removed, and the deferred proofs in the order the
    /// guest verifies them: the step proof, then the previous recursive proof.
    fn split(&self) -> Result<(MohoRecursiveInput, Vec<&AggregationInput>), ZkVmInputError> {
        let mut input = self.input.clone();
        let mut deferred = Vec::new();

        let step_deferred = is_deferred(&input.step_predicate);
        match (step_deferred, &self.step_proof) {
            (true, Some(proof)) => {
                let step = &input.incremental_step_proof;
                input.incremental_step_proof =
                    StepMohoProof::new(step.attestation().clone(), vec![]);
                deferred.push(proof);
            }
            (false, None) => {}
            (true, None) => {
                return Err(mismatch(
                    "step predicate is Sp1Compressed but no step proof given",
                ));
            }
            (false, Some(_)) => {
                return Err(mismatch("step proof given for a non-deferred predicate"));
            }
        }

        let prev_deferred =
            input.prev_recursive_proof.is_some() && is_deferred(&input.moho_predicate);
        match (prev_deferred, &self.prev_proof) {
            (true, Some(proof)) => {
                let prev = input.prev_recursive_proof.take().expect("checked above");
                let (attestation, _) = prev.into_parts();
                input.prev_recursive_proof = Some(RecursiveMohoProof::new(attestation, vec![]));
                deferred.push(proof);
            }
            (false, None) => {}
            (true, None) => {
                return Err(mismatch(
                    "moho predicate is Sp1Compressed but no previous proof given",
                ));
            }
            (false, Some(_)) => {
                return Err(mismatch(
                    "previous proof given for a non-deferred predicate",
                ));
            }
        }

        Ok((input, deferred))
    }
}

fn is_deferred(predicate: &PredicateKey) -> bool {
    predicate.id() == PredicateTypeId::Sp1Compressed.as_u8()
}

fn mismatch(reason: &str) -> ZkVmInputError {
    ZkVmInputError::InputBuild(reason.to_string())
}

/// A host-agnostic ZkVM “program” that encapsulates the recursive proof logic
/// for the Moho protocol.
#[derive(Debug)]
pub struct MohoRecursiveProgram;

impl ZkVmProgram for MohoRecursiveProgram {
    type Input = MohoProgramInput;
    type Output = MohoRecursiveOutput;

    fn name() -> String {
        "Moho Recursive".to_string()
    }

    fn proof_type() -> zkaleido::ProofType {
        zkaleido::ProofType::Compressed
    }

    fn prepare_input<'a, B>(input: &'a Self::Input) -> zkaleido::ZkVmInputResult<B::Input>
    where
        B: zkaleido::ZkVmInputBuilder<'a>,
    {
        let (guest_input, deferred) = input.split()?;
        let mut builder = B::new();
        builder.write_ssz(&guest_input)?;
        for proof in deferred {
            builder.write_proof(proof)?;
        }
        builder.build()
    }

    fn process_output<H>(
        public_values: &zkaleido::PublicValues,
    ) -> zkaleido::ZkVmResult<Self::Output>
    where
        H: zkaleido::ZkVmHost,
    {
        H::extract_ssz_public_output(public_values)
    }
}

impl MohoRecursiveProgram {
    /// Returns the native host for the moho recursive program
    pub fn native_host() -> NativeHost {
        NativeHost::new_with_random_key(process_recursive_moho_proof)
    }

    /// Executes the moho recursive program in the native mode
    pub fn execute(input: &MohoRecursiveInput) -> ZkVmResult<<Self as ZkVmProgram>::Output> {
        let input = MohoProgramInput::new(input.clone(), None, None);
        // Get the native host and delegate to the trait's execute method
        let host = Self::native_host();
        let summary = <Self as ZkVmProgram>::execute(&input, &host)?;
        <Self as ZkVmProgram>::process_output::<NativeHost>(summary.public_values())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::*;

    fn compressed() -> PredicateKey {
        PredicateKey::try_new(PredicateTypeId::Sp1Compressed, vec![7; 32]).unwrap()
    }

    fn aggregation(tag: u8) -> AggregationInput {
        use zkaleido::{
            ProgramId, Proof, ProofMetadata, ProofReceipt, ProofReceiptWithMetadata, ProofType,
            PublicValues, VerifyingKey, ZkVm,
        };
        AggregationInput::new(
            ProofReceiptWithMetadata::new(
                ProofReceipt::new(Proof::new(vec![tag]), PublicValues::new(vec![tag])),
                ProofMetadata::new(
                    ZkVm::SP1,
                    ProgramId([tag; 32]),
                    "v".to_owned(),
                    ProofType::Compressed,
                ),
            ),
            VerifyingKey::new(vec![tag]),
        )
    }

    #[test]
    fn split_strips_deferred_witnesses_in_verification_order() {
        let moho = SchnorrPredicate::new_random();
        let step = SchnorrPredicate::new_random();
        let mut input = create_input(2, 3, Some((1, 2)), &moho, &step);
        input.step_predicate = compressed();
        input.moho_predicate = compressed();

        let program_input =
            MohoProgramInput::new(input.clone(), Some(aggregation(1)), Some(aggregation(2)));
        let (guest, deferred) = program_input.split().unwrap();

        assert!(guest.incremental_step_proof.proof().is_empty());
        assert!(
            guest
                .prev_recursive_proof
                .as_ref()
                .unwrap()
                .proof()
                .is_empty()
        );
        assert_eq!(
            guest.incremental_step_proof.attestation(),
            input.incremental_step_proof.attestation()
        );
        let (first, second) = (aggregation(1), aggregation(2));
        assert_eq!(deferred, vec![&first, &second]);
    }

    #[test]
    fn split_keeps_witnesses_for_non_deferred_predicates() {
        let moho = SchnorrPredicate::new_random();
        let step = SchnorrPredicate::new_random();
        let input = create_input(2, 3, Some((1, 2)), &moho, &step);

        let program_input = MohoProgramInput::new(input.clone(), None, None);
        let (guest, deferred) = program_input.split().unwrap();

        assert_eq!(
            guest.incremental_step_proof.proof(),
            input.incremental_step_proof.proof()
        );
        assert!(deferred.is_empty());
    }

    #[test]
    fn split_rejects_missing_or_extra_deferred_proofs() {
        let moho = SchnorrPredicate::new_random();
        let step = SchnorrPredicate::new_random();
        let schnorr_input = create_input(2, 3, Some((1, 2)), &moho, &step);
        assert!(
            MohoProgramInput::new(schnorr_input, Some(aggregation(1)), None)
                .split()
                .is_err()
        );

        let mut compressed_input = create_input(2, 3, None, &moho, &step);
        compressed_input.step_predicate = compressed();
        assert!(
            MohoProgramInput::new(compressed_input, None, None)
                .split()
                .is_err()
        );
    }

    #[test]
    fn test_execute_base_case() {
        let moho = SchnorrPredicate::new_random();
        let step = SchnorrPredicate::new_random();

        let input = create_input(1, 2, None, &moho, &step);
        let output = MohoRecursiveProgram::execute(&input).unwrap();

        let expected = expected_attestation(1, 2, &step.predicate);
        assert_eq!(*output.attestation().genesis(), *expected.from());
        assert_eq!(*output.attestation().proven(), *expected.to());
    }

    #[test]
    fn test_execute_chained() {
        let moho = SchnorrPredicate::new_random();
        let step = SchnorrPredicate::new_random();

        let input = create_input(2, 3, Some((1, 2)), &moho, &step);
        let output = MohoRecursiveProgram::execute(&input).unwrap();

        let first = expected_attestation(1, 2, &step.predicate);
        let second = expected_attestation(2, 3, &step.predicate);
        assert_eq!(*output.attestation().genesis(), *first.from());
        assert_eq!(*output.attestation().proven(), *second.to());
    }
}
