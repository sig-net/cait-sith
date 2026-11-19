use elliptic_curve::{ops::Invert, scalar::IsHigh, Field, Group, ScalarPrimitive};
use subtle::ConditionallySelectable;

use crate::{
    compat::{self, CSCurve},
    participants::ParticipantList,
    protocol::{
        internal::{make_protocol, Context, SharedChannel},
        InitializationError, Participant, Protocol, ProtocolError,
    },
    threshold::{interpolate_zero, recv_open},
    PresignOutput,
};

/// Represents a signature with extra information, to support different variants of ECDSA.
///
/// An ECDSA signature is usually two scalars. The first scalar is derived from
/// a point on the curve, and because this process is lossy, some other variants
/// of ECDSA also include some extra information in order to recover this point.
///
/// Furthermore, some signature formats may disagree on how precisely to serialize
/// different values as bytes.
///
/// To support these variants, this simply gives you a normal signature, along with the entire
/// first point.
#[derive(Clone)]
pub struct FullSignature<C: CSCurve> {
    /// This is the entire first point.
    pub big_r: C::AffinePoint,
    /// This is the second scalar, normalized to be in the lower range.
    pub s: C::Scalar,
}

impl<C: CSCurve> FullSignature<C> {
    #[must_use]
    pub fn verify(&self, public_key: &C::AffinePoint, msg_hash: &C::Scalar) -> bool {
        let r: C::Scalar = compat::x_coordinate::<C>(&self.big_r);
        if r.is_zero().into() || self.s.is_zero().into() {
            return false;
        }
        let s_inv = self.s.invert_vartime().unwrap();
        let reproduced = (C::ProjectivePoint::generator() * (*msg_hash * s_inv))
            + (C::ProjectivePoint::from(*public_key) * (r * s_inv));
        compat::x_coordinate::<C>(&reproduced.into()) == r
    }
}

async fn do_sign<C: CSCurve>(
    mut chan: SharedChannel,
    participants: ParticipantList,
    me: Participant,
    threshold: usize,
    public_key: C::AffinePoint,
    presignature: PresignOutput<C>,
    msg_hash: C::Scalar,
) -> Result<FullSignature<C>, ProtocolError> {
    // Spec 1.1
    let r = compat::x_coordinate::<C>(&presignature.big_r);
    let s_i: ScalarPrimitive<C> = (msg_hash * presignature.k + r * presignature.sigma).into();

    // Spec 1.2
    let wait0 = chan.next_waitpoint();
    chan.send_many(wait0, &s_i).await;

    // Spec 2.1 + 2.2 + 2.3
    let sig = recv_open(
        &chan,
        wait0,
        &participants,
        threshold,
        (me, s_i),
        |shares| {
            let mut s =
                interpolate_zero::<C>(shares.iter().map(|(p, s_j)| (*p, (*s_j).into()))).ok()?;
            // Optionally, normalize s
            s.conditional_assign(&(-s), s.is_high());
            let sig = FullSignature {
                big_r: presignature.big_r,
                s,
            };
            sig.verify(&public_key, &msg_hash).then_some(sig)
        },
    )
    .await
    .ok_or_else(|| ProtocolError::AssertionFailed("signature failed to verify".to_string()))?;

    // Spec 2.4
    Ok(sig)
}

/// The signature protocol, allowing us to use a presignature to sign a message.
///
/// **WARNING** You must absolutely hash an actual message before passing it to
/// this function. Allowing the signing of arbitrary scalars *is* a security risk,
/// and this function only tolerates this risk to allow for genericity.
///
/// Completes on `threshold` shares that verify, our own included; tolerates one wrong share.
pub fn sign<C: CSCurve>(
    participants: &[Participant],
    me: Participant,
    threshold: usize,
    public_key: C::AffinePoint,
    presignature: PresignOutput<C>,
    msg_hash: C::Scalar,
) -> Result<impl Protocol<Output = FullSignature<C>>, InitializationError> {
    if participants.len() < 2 {
        return Err(InitializationError::BadParameters(format!(
            "participant count cannot be < 2, found: {}",
            participants.len()
        )));
    };
    if threshold < 2 || threshold > participants.len() {
        return Err(InitializationError::BadParameters(
            "threshold must be >= 2 and <= participant count".to_string(),
        ));
    }

    let participants = ParticipantList::new(participants).ok_or_else(|| {
        InitializationError::BadParameters("participant list cannot contain duplicates".to_string())
    })?;

    if !participants.contains(me) {
        return Err(InitializationError::BadParameters(
            "participant list must contain me".to_string(),
        ));
    }

    let ctx = Context::new();
    let fut = do_sign(
        ctx.shared_channel(),
        participants,
        me,
        threshold,
        public_key,
        presignature,
        msg_hash,
    );
    Ok(make_protocol(ctx, fut))
}

#[cfg(test)]
mod test {
    use std::error::Error;

    use ecdsa::Signature;
    use k256::{
        ecdsa::signature::Verifier, ecdsa::VerifyingKey, ProjectivePoint, PublicKey, Scalar,
        Secp256k1,
    };
    use rand_core::OsRng;

    use crate::{
        compat::scalar_hash,
        math::Polynomial,
        protocol::{run_protocol, run_protocol_results, Action},
    };

    use super::*;

    const MSG: &[u8] = b"hello?";

    #[allow(clippy::type_complexity)]
    type Protocols = Vec<(
        Participant,
        Box<dyn Protocol<Output = FullSignature<Secp256k1>>>,
    )>;

    /// Builds `sign` for the `running` participants out of `n`, over a dealt presignature.
    fn protocols(
        n: u32,
        threshold: usize,
        running: &[u32],
        corrupted: Option<u32>,
    ) -> (PublicKey, Protocols) {
        let f = Polynomial::<Secp256k1>::random(&mut OsRng, threshold);
        let x = f.evaluate_zero();
        let public_key = (ProjectivePoint::GENERATOR * x).to_affine();

        let g = Polynomial::<Secp256k1>::random(&mut OsRng, threshold);
        let k: Scalar = g.evaluate_zero();
        let big_r = (ProjectivePoint::GENERATOR * k.invert().unwrap()).to_affine();
        let h = Polynomial::<Secp256k1>::extend_random(&mut OsRng, threshold, &(k * x));

        let participants: Vec<_> = (0..n).map(Participant::from).collect();
        let mut protocols: Protocols = Vec::with_capacity(running.len());
        for &i in running {
            let p = Participant::from(i);
            let p_scalar = p.scalar::<Secp256k1>();
            let mut presignature = PresignOutput {
                big_r,
                k: g.evaluate(&p_scalar),
                sigma: h.evaluate(&p_scalar),
            };
            if corrupted == Some(i) {
                presignature.sigma += Scalar::ONE;
            }
            let protocol = sign(
                &participants,
                p,
                threshold,
                public_key,
                presignature,
                scalar_hash(MSG),
            )
            .unwrap();
            protocols.push((p, Box::new(protocol)));
        }
        (PublicKey::from_affine(public_key).unwrap(), protocols)
    }

    fn verify(
        public_key: &PublicKey,
        sig: &FullSignature<Secp256k1>,
    ) -> Result<(), Box<dyn Error>> {
        let sig = Signature::from_scalars(compat::x_coordinate::<Secp256k1>(&sig.big_r), sig.s)?;
        Ok(VerifyingKey::from(public_key).verify(MSG, &sig)?)
    }

    fn run(
        n: u32,
        threshold: usize,
        running: &[u32],
        corrupted: Option<u32>,
    ) -> Result<(), Box<dyn Error>> {
        let (public_key, protocols) = protocols(n, threshold, running, corrupted);
        let result = run_protocol(protocols)?;
        assert_eq!(result.len(), running.len());
        for (_, sig) in result {
            verify(&public_key, &sig)?;
        }
        Ok(())
    }

    #[test]
    fn test_sign() -> Result<(), Box<dyn Error>> {
        // Run 4 times for flakiness reasons
        for _ in 0..4 {
            run(2, 2, &[0, 1], None)?;
        }
        Ok(())
    }

    #[test]
    fn signs_when_only_threshold_participants_answer() -> Result<(), Box<dyn Error>> {
        run(5, 3, &[0, 2, 4], None)
    }

    #[test]
    fn signs_when_more_than_threshold_participants_answer() -> Result<(), Box<dyn Error>> {
        run(5, 3, &[0, 1, 2, 3, 4], None)
    }

    #[test]
    fn fails_when_every_answer_is_needed_and_one_is_wrong() {
        assert!(run(3, 3, &[0, 1, 2], Some(1)).is_err());
    }

    #[test]
    fn rejects_a_threshold_below_two_and_a_list_without_me() {
        let all: Vec<_> = (0..3u32).map(Participant::from).collect();
        let presignature = || PresignOutput::<Secp256k1> {
            big_r: ProjectivePoint::GENERATOR.to_affine(),
            k: Scalar::ONE,
            sigma: Scalar::ONE,
        };
        let public_key = ProjectivePoint::GENERATOR.to_affine();
        let try_sign = |participants: &[Participant], threshold| {
            sign(
                participants,
                all[0],
                threshold,
                public_key,
                presignature(),
                scalar_hash(MSG),
            )
            .map(|_| ())
        };
        assert!(try_sign(&all, 0).is_err());
        assert!(try_sign(&all, 1).is_err());
        assert!(try_sign(&all[1..], 2).is_err());
        assert!(try_sign(&all, 2).is_ok());
    }

    #[test]
    fn ignores_undecodable_messages_and_unknown_senders() {
        let (public_key, mut protocols) = protocols(3, 2, &[0, 1], None);
        let (other, mut sender) = protocols.pop().unwrap();
        let (_, mut receiver) = protocols.pop().unwrap();
        let Action::SendMany(share) = sender.poke().unwrap() else {
            panic!("expected a share");
        };
        assert!(matches!(receiver.poke().unwrap(), Action::SendMany(_)));

        let mut truncated = share.clone();
        truncated.truncate(share.len() - 3);
        receiver.message(Participant::from(77u32), truncated.clone());
        receiver.message(other, truncated);
        receiver.message(Participant::from(77u32), share.clone());
        assert!(matches!(receiver.poke().unwrap(), Action::Wait));

        receiver.message(other, share);
        let Action::Return(sig) = receiver.poke().unwrap() else {
            panic!("expected a signature");
        };
        verify(&public_key, &sig).unwrap();
    }

    #[test]
    fn honest_participants_sign_despite_one_wrong_share() -> Result<(), Box<dyn Error>> {
        for corrupted in 0..5 {
            let (public_key, protocols) = protocols(5, 3, &[0, 1, 2, 3, 4], Some(corrupted));
            for (p, result) in run_protocol_results(protocols) {
                if p == Participant::from(corrupted) {
                    assert!(result.is_err());
                } else {
                    verify(&public_key, &result?)?;
                }
            }
        }
        Ok(())
    }
}
