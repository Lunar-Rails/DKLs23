//! What threshold ECDSA costs on NIST P-521 next to secp256k1.
//!
//! Without arguments it prints, for each curve, the time of the primitives
//! the protocols are made of, the time of every phase of a key generation
//! and of a signing session, and the size of their messages:
//!
//! ```sh
//! cargo run --release -p dkls23-secp521r1 --example costs
//! ```
//!
//! With a curve, a ceremony and a number of seconds it repeats that ceremony,
//! so a sampling profiler can attach to it:
//!
//! ```sh
//! cargo run --release -p dkls23-secp521r1 --example costs -- p521 sign 10
//! ```

use std::collections::BTreeMap;
use std::hint::black_box;
use std::time::{Duration, Instant};

use dkls23_secp521r1::curve::DklsCurve;
use dkls23_secp521r1::protocols::dkg::{
    BroadcastDerivationPhase2to4, BroadcastDerivationPhase3to4, ProofCommitment,
    TransmitInitMulPhase3to4, TransmitInitZeroSharePhase2to4, TransmitInitZeroSharePhase3to4,
};
use dkls23_secp521r1::protocols::dkg_session::DkgSession;
use dkls23_secp521r1::protocols::re_key::re_key;
use dkls23_secp521r1::protocols::sign_session::SignSession;
use dkls23_secp521r1::protocols::signing::{
    Broadcast3to4, SignData, TransmitPhase1to2, TransmitPhase2to3,
};
use dkls23_secp521r1::protocols::{Parameters, Party, PartyIndex};
use dkls23_secp521r1::utilities::hashes::{tagged_hash, tagged_hash_as_scalar};
use dkls23_secp521r1::utilities::multiplication::L;
use dkls23_secp521r1::utilities::rng;
use group::ff::Field;
use group::{Curve, CurveAffine, Group};
use p521::elliptic_curve::ops::{LinearCombination, MulByGeneratorVartime, MulVartime};
use serde::Serialize;

const POINT_ROUNDS: u32 = 2_000;

fn per_call<T>(label: &str, iterations: u32, mut work: impl FnMut() -> T) {
    for _ in 0..iterations / 10 {
        black_box(work());
    }

    let started = Instant::now();
    for _ in 0..iterations {
        black_box(work());
    }
    println!("  {label:<44} {:>10.2?}", started.elapsed() / iterations);
}

fn primitives<C: DklsCurve>() {
    let mut rng = rng::get_rng();
    let a = C::Scalar::random(&mut rng);
    let b = C::Scalar::random(&mut rng);
    let generator = <C::AffinePoint as CurveAffine>::generator();
    let point = (generator * b).to_affine();
    let projective: C::ProjectivePoint = point.into();
    let projective_generator = C::ProjectivePoint::generator();

    per_call("G*k, as the core does it", POINT_ROUNDS, || {
        (generator * a).to_affine()
    });
    per_call("G*k, mul_by_generator (table)", POINT_ROUNDS, || {
        C::ProjectivePoint::mul_by_generator(&a).to_affine()
    });
    per_call("G*k, mul_by_generator_vartime", POINT_ROUNDS, || {
        C::ProjectivePoint::mul_by_generator_vartime(&a).to_affine()
    });
    per_call("P*k", POINT_ROUNDS, || (point * a).to_affine());
    per_call("P*k, mul_vartime", POINT_ROUNDS, || {
        projective.mul_vartime(&a).to_affine()
    });
    per_call("G*a + P*b, as the core does it", POINT_ROUNDS, || {
        ((generator * a) + (point * b)).to_affine()
    });
    per_call("G*a + P*b, lincomb", POINT_ROUNDS, || {
        <C::ProjectivePoint as LinearCombination<[(C::ProjectivePoint, C::Scalar); 2]>>::lincomb(&[
            (projective_generator, a),
            (projective, b),
        ])
        .to_affine()
    });
    per_call("G*a + P*b, lincomb_vartime", POINT_ROUNDS, || {
        <C::ProjectivePoint as LinearCombination<[(C::ProjectivePoint, C::Scalar); 2]>>::lincomb_vartime(&[
            (projective_generator, a),
            (projective, b),
        ])
        .to_affine()
    });
    per_call("scalar * scalar", 200_000, || a * b);
    per_call("scalar inversion", 3_000, || a.invert());
    per_call("random scalar", 20_000, || C::Scalar::random(&mut rng));
    per_call("hash to scalar", 20_000, || {
        tagged_hash_as_scalar::<C>(b"tag", &[b"session", &[1u8; 32]])
    });
    per_call("SHA-256 tagged hash", 200_000, || {
        tagged_hash(b"tag", &[b"session", &[1u8; 32]])
    });
}

fn addressed<T: Clone>(sent: &[Vec<T>], is_mine: impl Fn(&T) -> bool) -> Vec<T> {
    sent.iter()
        .flatten()
        .filter(|message| is_mine(message))
        .cloned()
        .collect()
}

fn size<T: Serialize>(message: &T) -> usize {
    postcard::to_allocvec(message).unwrap().len()
}

fn key_generation<C: DklsCurve>(share_count: u8, report: bool) -> Vec<Party<C>>
where
    C::Scalar: Serialize,
    C::AffinePoint: Serialize,
{
    let parameters = Parameters::new(2, share_count).unwrap();
    let indices: Vec<PartyIndex> = (1..=share_count)
        .map(|index| PartyIndex::new(index).unwrap())
        .collect();
    let mut sessions: Vec<DkgSession<C>> = indices
        .iter()
        .map(|&index| DkgSession::new(parameters.clone(), index, b"profile".to_vec()))
        .collect();
    let mut phases = [Duration::ZERO; 4];

    let started = Instant::now();
    let fragments: Vec<Vec<C::Scalar>> = sessions.iter().map(DkgSession::phase1).collect();
    phases[0] = started.elapsed();

    let mut proofs_commitments: Vec<ProofCommitment<C>> = Vec::new();
    let mut zero_2to4: Vec<Vec<TransmitInitZeroSharePhase2to4>> = Vec::new();
    let mut bip_2to4: BTreeMap<PartyIndex, BroadcastDerivationPhase2to4> = BTreeMap::new();
    let started = Instant::now();
    for (position, session) in sessions.iter_mut().enumerate() {
        let received: Vec<C::Scalar> = fragments.iter().map(|row| row[position]).collect();
        let (proof_commitment, zero, bip) = session.phase2(&received).unwrap();
        proofs_commitments.push(proof_commitment);
        zero_2to4.push(zero);
        bip_2to4.insert(indices[position], bip);
    }
    phases[1] = started.elapsed();

    let mut zero_3to4: Vec<Vec<TransmitInitZeroSharePhase3to4>> = Vec::new();
    let mut mul_3to4: Vec<Vec<TransmitInitMulPhase3to4<C>>> = Vec::new();
    let mut bip_3to4: BTreeMap<PartyIndex, BroadcastDerivationPhase3to4> = BTreeMap::new();
    let started = Instant::now();
    for (position, session) in sessions.iter_mut().enumerate() {
        let (zero, mul, bip) = session.phase3().unwrap();
        zero_3to4.push(zero);
        mul_3to4.push(mul);
        bip_3to4.insert(indices[position], bip);
    }
    phases[2] = started.elapsed();

    let mut parties: Vec<Party<C>> = Vec::new();
    let started = Instant::now();
    for (position, session) in sessions.into_iter().enumerate() {
        let receiver = indices[position];
        let (party, _) = session
            .phase4(
                &proofs_commitments,
                &addressed(&zero_2to4, |message| message.parties.receiver == receiver),
                &addressed(&zero_3to4, |message| message.parties.receiver == receiver),
                &addressed(&mul_3to4, |message| message.parties.receiver == receiver),
                &bip_2to4,
                &bip_3to4,
                |_| String::new(),
            )
            .unwrap();
        parties.push(party);
    }
    phases[3] = started.elapsed();

    if report {
        let parties_count = u32::from(share_count);
        println!("  key generation, per party ({share_count} parties):");
        for (phase, time) in phases.iter().enumerate() {
            println!("    phase {}: {:>10.2?}", phase + 1, *time / parties_count);
        }
        println!(
            "    messages: proof+commitment {} B, mul init (per peer) {} B, zero 2to4 {} B, zero 3to4 {} B, scalar fragment {} B",
            size(&proofs_commitments[0]),
            size(&mul_3to4[0][0]),
            size(&zero_2to4[0][0]),
            size(&zero_3to4[0][0]),
            size(&fragments[0][0]),
        );
        println!("    stored party (key share): {} B", size(&parties[0]));
    }

    parties
}

fn signing<C: DklsCurve>(signers: &[&Party<C>], digest: &[u8], report: bool)
where
    C::Scalar: Serialize,
    C::AffinePoint: Serialize,
{
    let indices: Vec<PartyIndex> = signers.iter().map(|party| party.party_index).collect();
    let mut phases = [Duration::ZERO; 4];

    let mut sessions: Vec<SignSession<'_, C>> = Vec::new();
    let mut round1: Vec<Vec<TransmitPhase1to2>> = Vec::new();
    let started = Instant::now();
    for &party in signers {
        let data = SignData {
            sign_id: b"profile".to_vec(),
            counterparties: indices
                .iter()
                .copied()
                .filter(|&index| index != party.party_index)
                .collect(),
            message_hash: digest.to_vec(),
        };
        let (session, transmit) = SignSession::new(party, data).unwrap();
        sessions.push(session);
        round1.push(transmit);
    }
    phases[0] = started.elapsed();

    let mut round2: Vec<Vec<TransmitPhase2to3<C>>> = Vec::new();
    let started = Instant::now();
    for (session, &index) in sessions.iter_mut().zip(&indices) {
        let received = addressed(&round1, |message| message.parties.receiver == index);
        round2.push(session.phase2(&received).unwrap());
    }
    phases[1] = started.elapsed();

    let mut broadcasts: Vec<Broadcast3to4<C>> = Vec::new();
    let started = Instant::now();
    for (session, &index) in sessions.iter_mut().zip(&indices) {
        let received = addressed(&round2, |message| message.parties.receiver == index);
        broadcasts.push(session.phase3(&received).unwrap());
    }
    phases[2] = started.elapsed();

    let started = Instant::now();
    for session in sessions {
        black_box(session.phase4(&broadcasts, false).unwrap());
    }
    phases[3] = started.elapsed();

    if report {
        let signers_count = u32::try_from(signers.len()).unwrap();
        println!("  signing, per signer ({} signers):", signers.len());
        for (phase, time) in phases.iter().enumerate() {
            println!("    phase {}: {:>10.2?}", phase + 1, *time / signers_count);
        }
        println!(
            "    messages: 1to2 {} B, 2to3 {} B, broadcast {} B",
            size(&round1[0][0]),
            size(&round2[0][0]),
            size(&broadcasts[0]),
        );
    }
}

fn multiplication<C: DklsCurve>(parties: &[Party<C>]) {
    let sender = &parties[0].mul_senders[&PartyIndex::new(2).unwrap()];
    let receiver = &parties[1].mul_receivers[&PartyIndex::new(1).unwrap()];
    let inputs = vec![C::Scalar::ONE; usize::from(L)];
    let rounds = 20;
    let mut steps = [Duration::ZERO; 3];

    for _ in 0..rounds {
        let started = Instant::now();
        let (_, kept, to_sender) = receiver.run_phase1(b"profile").unwrap();
        steps[0] += started.elapsed();

        let started = Instant::now();
        let (_, to_receiver) = sender.run(b"profile", &inputs, &to_sender).unwrap();
        steps[1] += started.elapsed();

        let started = Instant::now();
        black_box(
            receiver
                .run_phase2(b"profile", &kept, &to_receiver)
                .unwrap(),
        );
        steps[2] += started.elapsed();
    }

    println!("  one multiplication:");
    println!("    receiver, first message:  {:>10.2?}", steps[0] / rounds);
    println!("    sender:                   {:>10.2?}", steps[1] / rounds);
    println!("    receiver, finish:         {:>10.2?}", steps[2] / rounds);
}

fn dealt<C: DklsCurve>(share_count: u8) -> Vec<Party<C>> {
    let parameters = Parameters::new(2, share_count).unwrap();
    let secret_key = C::Scalar::random(&mut rng::get_rng());
    re_key::<C>(&parameters, b"profile", &secret_key, None, |_| {
        String::new()
    })
    .0
}

fn report<C: DklsCurve>(name: &str, digest: &[u8])
where
    C::Scalar: Serialize,
    C::AffinePoint: Serialize,
{
    println!("{name}");
    primitives::<C>();
    let parties = key_generation::<C>(3, true);
    signing::<C>(&[&parties[0], &parties[2]], digest, true);
    multiplication::<C>(&dealt::<C>(2));
    println!();
}

fn spin<C: DklsCurve>(what: &str, digest: &[u8], seconds: u64)
where
    C::Scalar: Serialize,
    C::AffinePoint: Serialize,
{
    let parties = dealt::<C>(2);
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let mut rounds = 0u32;
    while Instant::now() < deadline {
        match what {
            "sign" => signing::<C>(&[&parties[0], &parties[1]], digest, false),
            _ => {
                black_box(key_generation::<C>(2, false));
            }
        }
        rounds += 1;
    }
    println!("{rounds} rounds of {what}");
}

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match arguments.as_slice() {
        [] => {
            report::<k256::Secp256k1>("secp256k1", &[7u8; 32]);
            report::<p521::NistP521>("P-521", &[7u8; 64]);
        }
        [curve, what, seconds] => {
            let seconds = seconds.parse().unwrap();
            if curve == "k256" {
                spin::<k256::Secp256k1>(what, &[7u8; 32], seconds);
            } else {
                spin::<p521::NistP521>(what, &[7u8; 64], seconds);
            }
        }
        _ => panic!("usage: costs [k256|p521 sign|keygen <seconds>]"),
    }
}
