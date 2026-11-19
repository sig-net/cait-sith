//! Opening a threshold-shared value from `threshold` of the shares that arrive.
//! Every opened value is checked by the caller's `open` before it is returned.

use elliptic_curve::Field;
use serde::de::DeserializeOwned;

use crate::compat::CSCurve;
use crate::participants::{ParticipantCounter, ParticipantList};
use crate::protocol::internal::{SharedChannel, Waitpoint};
use crate::protocol::{Participant, ProtocolError};

/// Receives shares until `open` accepts `threshold` of them, `mine` included.
/// Returns `None` once every participant has answered and no subset was accepted.
pub(crate) async fn recv_open<T: DeserializeOwned, V>(
    chan: &SharedChannel,
    waitpoint: Waitpoint,
    participants: &ParticipantList,
    threshold: usize,
    mine: (Participant, T),
    open: impl Fn(&[&(Participant, T)]) -> Option<V>,
) -> Option<V> {
    let mut seen = ParticipantCounter::new(participants);
    seen.put(mine.0);
    let mut shares = vec![mine];
    while !seen.full() {
        // A message that does not decode is skipped; its sender may send a valid share.
        let Ok((from, share)) = chan.recv(waitpoint).await else {
            continue;
        };
        if !seen.put(from) {
            continue;
        }
        shares.push((from, share));
        if let Some(opened) = open_with_newest(&shares, threshold, &open) {
            return Some(opened);
        }
    }
    None
}

/// Tries the first `threshold` shares, or the newest in place of each earlier one.
/// Our own share, the first, always stays: this recovers from one wrong share.
fn open_with_newest<T, V>(
    shares: &[(Participant, T)],
    threshold: usize,
    open: &impl Fn(&[&(Participant, T)]) -> Option<V>,
) -> Option<V> {
    if shares.len() < threshold {
        return None;
    }
    let (first, newest) = (&shares[..threshold], shares.last()?);
    if shares.len() == threshold {
        return open(&first.iter().collect::<Vec<_>>());
    }
    (1..threshold).find_map(|left_out| {
        let subset: Vec<_> = first
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != left_out)
            .map(|(_, share)| share)
            .chain([newest])
            .collect();
        open(&subset)
    })
}

/// Interpolates `f(0)` from shares `f(p)` of distinct participants.
pub(crate) fn interpolate_zero<C: CSCurve>(
    shares: impl IntoIterator<Item = (Participant, C::Scalar)>,
) -> Result<C::Scalar, ProtocolError> {
    let shares: Vec<_> = shares.into_iter().collect();
    let senders: Vec<_> = shares.iter().map(|(p, _)| *p).collect();
    let senders = ParticipantList::new(&senders).ok_or_else(|| {
        ProtocolError::AssertionFailed("shares from duplicate participants".to_string())
    })?;
    Ok(shares.iter().fold(C::Scalar::ZERO, |acc, (p, share)| {
        acc + senders.lagrange::<C>(*p) * share
    }))
}

#[cfg(test)]
mod test {
    use k256::{Scalar, Secp256k1};
    use rand_core::OsRng;

    use super::*;
    use crate::math::Polynomial;

    fn shares_of(f: &Polynomial<Secp256k1>, ids: &[u32]) -> Vec<(Participant, Scalar)> {
        ids.iter()
            .map(|&i| {
                let p = Participant::from(i);
                (p, f.evaluate(&p.scalar::<Secp256k1>()))
            })
            .collect()
    }

    #[test]
    fn every_threshold_subset_opens_the_same_value() {
        let threshold = 3;
        let f = Polynomial::<Secp256k1>::random(&mut OsRng, threshold);
        let ids = [0u32, 1, 2, 3, 4];
        for a in 0..ids.len() {
            for b in a + 1..ids.len() {
                for c in b + 1..ids.len() {
                    let subset = shares_of(&f, &[ids[a], ids[b], ids[c]]);
                    assert_eq!(
                        interpolate_zero::<Secp256k1>(subset).unwrap(),
                        f.evaluate_zero()
                    );
                }
            }
        }
    }

    #[test]
    fn fewer_than_threshold_shares_open_another_value() {
        let f = Polynomial::<Secp256k1>::random(&mut OsRng, 3);
        let opened = interpolate_zero::<Secp256k1>(shares_of(&f, &[0, 1])).unwrap();
        assert_ne!(opened, f.evaluate_zero());
    }

    #[test]
    fn duplicate_participants_are_rejected() {
        let f = Polynomial::<Secp256k1>::random(&mut OsRng, 2);
        assert!(interpolate_zero::<Secp256k1>(shares_of(&f, &[1, 1])).is_err());
    }
}
