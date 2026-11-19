use elliptic_curve::{Field, Group, ScalarPrimitive};

use crate::compat::CSCurve;
use crate::protocol::internal::{make_protocol, Context, SharedChannel};
use crate::protocol::{InitializationError, Protocol};
use crate::threshold::{interpolate_zero, recv_open};
use crate::triples::{TriplePub, TripleShare};
use crate::KeygenOutput;
use crate::{
    participants::ParticipantList,
    protocol::{Participant, ProtocolError},
};

/// The output of the presigning protocol.
///
/// This output is basically all the parts of the signature that we can perform
/// without knowing the message.
#[derive(Debug, Clone)]
pub struct PresignOutput<C: CSCurve> {
    /// The public nonce commitment.
    pub big_r: C::AffinePoint,
    /// Our share of the nonce value.
    pub k: C::Scalar,
    /// Our share of the sigma value.
    pub sigma: C::Scalar,
}

/// The arguments needed to create a presignature.
#[derive(Debug, Clone)]
pub struct PresignArguments<C: CSCurve> {
    /// The first triple's public information, and our share.
    pub triple0: (TripleShare<C>, TriplePub<C>),
    /// Ditto, for the second triple.
    pub triple1: (TripleShare<C>, TriplePub<C>),
    /// The output of key generation, i.e. our share of the secret key, and the public key.
    pub keygen_out: KeygenOutput<C>,
    /// The desired threshold for the presignature, which must match the original threshold
    pub threshold: usize,
}

async fn do_presign<C: CSCurve>(
    mut chan: SharedChannel,
    participants: ParticipantList,
    me: Participant,
    args: PresignArguments<C>,
) -> Result<PresignOutput<C>, ProtocolError> {
    // Spec 1.2
    let big_k: C::ProjectivePoint = args.triple0.1.big_a.into();

    let big_d = args.triple0.1.big_b;
    let big_kd = args.triple0.1.big_c;

    let big_x: C::ProjectivePoint = args.keygen_out.public_key.into();

    let big_a: C::ProjectivePoint = args.triple1.1.big_a.into();
    let big_b: C::ProjectivePoint = args.triple1.1.big_b.into();

    let k_i = args.triple0.0.a;
    let kd_i: ScalarPrimitive<C> = args.triple0.0.c.into();

    let a_i = args.triple1.0.a;
    let b_i = args.triple1.0.b;
    let c_i = args.triple1.0.c;

    let x_i = args.keygen_out.private_share;

    // Spec 1.3
    let ka_i: ScalarPrimitive<C> = (k_i + a_i).into();
    let xb_i: ScalarPrimitive<C> = (x_i + b_i).into();

    // Spec 1.4
    let wait0 = chan.next_waitpoint();
    chan.send_many(wait0, &(kd_i, ka_i, xb_i)).await;

    // Spec 2.1, 2.2 and 2.3
    let (kd, ka, xb) = recv_open(
        &chan,
        wait0,
        &participants,
        args.threshold,
        (me, (kd_i, ka_i, xb_i)),
        |shares| {
            // A zero share means its sender had no triple.
            if shares.iter().any(|(_, (kd_j, _, _))| kd_j.is_zero().into()) {
                return None;
            }
            let kd =
                interpolate_zero::<C>(shares.iter().map(|(p, (kd_j, _, _))| (*p, (*kd_j).into())))
                    .ok()?;
            let ka =
                interpolate_zero::<C>(shares.iter().map(|(p, (_, ka_j, _))| (*p, (*ka_j).into())))
                    .ok()?;
            let xb =
                interpolate_zero::<C>(shares.iter().map(|(p, (_, _, xb_j))| (*p, (*xb_j).into())))
                    .ok()?;
            let g = C::ProjectivePoint::generator();
            let correct =
                big_kd == (g * kd).into() && g * ka == big_k + big_a && g * xb == big_x + big_b;
            correct.then_some((kd, ka, xb))
        },
    )
    .await
    .ok_or_else(|| {
        ProtocolError::AssertionFailed("received incorrect shares of kd, ka or xb".to_string())
    })?;

    // Spec 2.4
    let kd_inv: Option<C::Scalar> = kd.invert().into();
    let kd_inv =
        kd_inv.ok_or_else(|| ProtocolError::AssertionFailed("failed to invert kd".to_string()))?;
    let big_r = (C::ProjectivePoint::from(big_d) * kd_inv).into();

    // Spec 2.5
    let sigma_i = ka * x_i - (xb * a_i - c_i);

    Ok(PresignOutput {
        big_r,
        k: k_i,
        sigma: sigma_i,
    })
}

/// The presignature protocol.
///
/// This is the first phase of performing a signature, in which we perform
/// all the work we can do without yet knowing the message to be signed.
///
/// This work does depend on the private key though, and it's crucial
/// that a presignature is never reused.
///
/// Completes on `threshold` shares that pass the checks; tolerates one wrong share among the first.
/// The key share and both triple shares must be `me`'s shares under the same identifier.
pub fn presign<C: CSCurve>(
    participants: &[Participant],
    me: Participant,
    args: PresignArguments<C>,
) -> Result<impl Protocol<Output = PresignOutput<C>>, InitializationError> {
    if participants.len() < 2 {
        return Err(InitializationError::BadParameters(format!(
            "participant count cannot be < 2, found: {}",
            participants.len()
        )));
    };
    // Spec 1.1
    if args.threshold < 2 || args.threshold > participants.len() {
        return Err(InitializationError::BadParameters(
            "threshold must be >= 2 and <= participant count".to_string(),
        ));
    }
    // NOTE: We omit the check that the new participant set was present for
    // the triple generation, because presumably they need to have been present
    // in order to have shares.

    // Also check that we have enough participants to reconstruct shares.
    if args.threshold != args.triple0.1.threshold || args.threshold != args.triple1.1.threshold {
        return Err(InitializationError::BadParameters(
            "New threshold must match the threshold of both triples".to_string(),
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
    let fut = do_presign(ctx.shared_channel(), participants, me, args);
    Ok(make_protocol(ctx, fut))
}

#[cfg(test)]
mod test {
    use super::*;
    use rand_core::OsRng;

    use crate::{
        math::Polynomial,
        protocol::{run_protocol, run_protocol_results},
        triples,
    };

    use k256::{ProjectivePoint, Scalar, Secp256k1};

    #[allow(clippy::type_complexity)]
    type Protocols = Vec<(
        Participant,
        Box<dyn Protocol<Output = PresignOutput<Secp256k1>>>,
    )>;

    /// Which of a participant's inputs is wrong.
    #[derive(Clone, Copy, PartialEq)]
    enum Wrong {
        Kd,
        Xb,
        /// A kd share that is zero although it lies on the polynomial; needs threshold 2.
        ZeroKd,
    }

    /// Builds `presign` for the `running` participants out of `n`; returns the key too.
    fn protocols(
        n: u32,
        threshold: usize,
        running: &[u32],
        corrupted: Option<(u32, Wrong)>,
    ) -> (Scalar, Protocols) {
        let participants: Vec<_> = (0..n).map(Participant::from).collect();
        let f = Polynomial::<Secp256k1>::random(&mut OsRng, threshold);
        let x = f.evaluate_zero();
        let big_x = (ProjectivePoint::GENERATOR * x).to_affine();

        let (triple0_pub, mut triple0_shares) = triples::deal(&mut OsRng, &participants, threshold);
        if let Some((j, Wrong::ZeroKd)) = corrupted {
            // kd(z) = kd * (1 - z / p_j) shares the same kd and is zero at p_j.
            assert_eq!(threshold, 2);
            let scalars: Vec<_> = participants
                .iter()
                .map(|p| p.scalar::<Secp256k1>())
                .collect();
            let kd = interpolate_zero::<Secp256k1>(
                participants
                    .iter()
                    .zip(&triple0_shares)
                    .take(2)
                    .map(|(p, share)| (*p, share.c)),
            )
            .unwrap();
            let p_j_inv = scalars[j as usize].invert().unwrap();
            for (z, share) in scalars.iter().zip(&mut triple0_shares) {
                share.c = kd * (Scalar::ONE - *z * p_j_inv);
            }
        }
        let (triple1_pub, triple1_shares) = triples::deal(&mut OsRng, &participants, threshold);

        let mut protocols: Protocols = Vec::with_capacity(running.len());
        for &i in running {
            let p = participants[i as usize];
            let mut triple0 = triple0_shares[i as usize].clone();
            let mut private_share = f.evaluate(&p.scalar::<Secp256k1>());
            match corrupted {
                Some((j, Wrong::Kd)) if j == i => triple0.c += Scalar::ONE,
                Some((j, Wrong::Xb)) if j == i => private_share += Scalar::ONE,
                _ => {}
            }
            let protocol = presign(
                &participants,
                p,
                PresignArguments {
                    triple0: (triple0, triple0_pub.clone()),
                    triple1: (triple1_shares[i as usize].clone(), triple1_pub.clone()),
                    keygen_out: KeygenOutput {
                        private_share,
                        public_key: big_x,
                    },
                    threshold,
                },
            )
            .unwrap();
            protocols.push((p, Box::new(protocol)));
        }
        (x, protocols)
    }

    /// Every window of `threshold` outputs opens k and sigma = k * x.
    fn check(x: Scalar, threshold: usize, outputs: &[(Participant, PresignOutput<Secp256k1>)]) {
        let big_r = outputs[0].1.big_r;
        assert!(outputs.iter().all(|(_, out)| out.big_r == big_r));
        for opened in outputs.windows(threshold) {
            let k =
                interpolate_zero::<Secp256k1>(opened.iter().map(|(p, out)| (*p, out.k))).unwrap();
            let sigma =
                interpolate_zero::<Secp256k1>(opened.iter().map(|(p, out)| (*p, out.sigma)))
                    .unwrap();
            assert_eq!(ProjectivePoint::GENERATOR * k.invert().unwrap(), big_r);
            assert_eq!(sigma, k * x);
        }
    }

    fn run(
        n: u32,
        threshold: usize,
        running: &[u32],
        corrupted: Option<(u32, Wrong)>,
    ) -> Result<(), ProtocolError> {
        let (x, protocols) = protocols(n, threshold, running, corrupted);
        let result = run_protocol(protocols)?;
        assert_eq!(result.len(), running.len());
        check(x, threshold, &result);
        Ok(())
    }

    #[test]
    fn test_presign() {
        run(4, 2, &[0, 1, 2], None).unwrap();
    }

    #[test]
    fn presigns_when_only_threshold_participants_answer() {
        run(5, 3, &[0, 2, 4], None).unwrap();
    }

    #[test]
    fn presigns_when_all_participants_answer() {
        run(5, 3, &[0, 1, 2, 3, 4], None).unwrap();
    }

    #[test]
    fn fails_when_every_answer_is_needed_and_one_is_wrong() {
        assert!(run(3, 3, &[0, 1, 2], Some((1, Wrong::Kd))).is_err());
        assert!(run(3, 3, &[0, 1, 2], Some((1, Wrong::Xb))).is_err());
    }

    #[test]
    fn refuses_a_kd_share_that_is_zero() {
        // The same sharing presigns as long as the zero share is not sent.
        run(3, 2, &[0, 1], Some((2, Wrong::ZeroKd))).unwrap();
        assert!(run(2, 2, &[0, 1], Some((1, Wrong::ZeroKd))).is_err());
    }

    #[test]
    fn rejects_a_threshold_below_two_and_a_list_without_me() {
        let all: Vec<_> = (0..3u32).map(Participant::from).collect();
        let try_presign = |participants: &[Participant], threshold| {
            let (triple0_pub, mut triple0_shares) = triples::deal(&mut OsRng, &all, threshold);
            let (triple1_pub, mut triple1_shares) = triples::deal(&mut OsRng, &all, threshold);
            presign(
                participants,
                all[0],
                PresignArguments::<Secp256k1> {
                    triple0: (triple0_shares.remove(0), triple0_pub),
                    triple1: (triple1_shares.remove(0), triple1_pub),
                    keygen_out: KeygenOutput {
                        private_share: Scalar::ONE,
                        public_key: ProjectivePoint::GENERATOR.to_affine(),
                    },
                    threshold,
                },
            )
            .map(|_| ())
        };
        assert!(try_presign(&all, 1).is_err());
        assert!(try_presign(&all[1..], 2).is_err());
        assert!(try_presign(&all, 2).is_ok());
    }

    #[test]
    fn honest_participants_presign_despite_one_wrong_share() {
        for wrong in [Wrong::Kd, Wrong::Xb] {
            for corrupted in 0..5 {
                let (x, protocols) = protocols(5, 3, &[0, 1, 2, 3, 4], Some((corrupted, wrong)));
                let mut honest = Vec::new();
                for (p, result) in run_protocol_results(protocols) {
                    if p == Participant::from(corrupted) {
                        assert!(result.is_err());
                    } else {
                        honest.push((p, result.unwrap()));
                    }
                }
                check(x, 3, &honest);
            }
        }
    }
}
