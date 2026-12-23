//! Pins every byte a key generation and a signing session exchange.
//!
//! The digests below were recorded with DKLs23 v0.6.2 under the deterministic
//! test RNG. A change to the wire format, to an oracle, or to the order in
//! which randomness is drawn on these curves fails here.

use std::collections::BTreeMap;

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::curve::DklsCurve;
use crate::protocols::dkg::{
    BroadcastDerivationPhase2to4, BroadcastDerivationPhase3to4, ProofCommitment,
    TransmitInitMulPhase3to4, TransmitInitZeroSharePhase2to4, TransmitInitZeroSharePhase3to4,
};
use crate::protocols::dkg_session::DkgSession;
use crate::protocols::sign_session::SignSession;
use crate::protocols::signing::{Broadcast3to4, SignData, TransmitPhase1to2, TransmitPhase2to3};
use crate::protocols::{Parameters, Party, PartyIndex};

const SHARE_COUNT: u8 = 2;

struct Transcript(Sha256);

impl Transcript {
    fn absorb<T: Serialize + ?Sized>(&mut self, label: &str, value: &T) {
        let bytes = postcard::to_allocvec(value).expect("value serializes");
        self.0.update((label.len() as u64).to_be_bytes());
        self.0.update(label.as_bytes());
        self.0.update((bytes.len() as u64).to_be_bytes());
        self.0.update(&bytes);
    }

    fn finish(self) -> String {
        hex::encode(self.0.finalize())
    }
}

fn addressed<T: Clone>(sent: &[Vec<T>], is_mine: impl Fn(&T) -> bool) -> Vec<T> {
    sent.iter()
        .flatten()
        .filter(|message| is_mine(message))
        .cloned()
        .collect()
}

fn generate_key<C: DklsCurve>(transcript: &mut Transcript) -> Vec<Party<C>>
where
    C::Scalar: Serialize,
    C::AffinePoint: Serialize,
{
    let parameters = Parameters::new(SHARE_COUNT, SHARE_COUNT).unwrap();
    let indices: Vec<PartyIndex> = (1..=SHARE_COUNT)
        .map(|index| PartyIndex::new(index).unwrap())
        .collect();
    let mut sessions: Vec<DkgSession<C>> = indices
        .iter()
        .map(|&index| DkgSession::new(parameters.clone(), index, vec![7u8; 32]))
        .collect();

    let fragments: Vec<Vec<C::Scalar>> = sessions.iter().map(DkgSession::phase1).collect();
    transcript.absorb("dkg/poly-fragments", &fragments);

    let mut proofs_commitments: Vec<ProofCommitment<C>> = Vec::new();
    let mut zero_2to4: Vec<Vec<TransmitInitZeroSharePhase2to4>> = Vec::new();
    let mut bip_2to4: BTreeMap<PartyIndex, BroadcastDerivationPhase2to4> = BTreeMap::new();
    for (position, session) in sessions.iter_mut().enumerate() {
        let received: Vec<C::Scalar> = fragments.iter().map(|row| row[position]).collect();
        let (proof_commitment, zero, bip) = session.phase2(&received).unwrap();
        proofs_commitments.push(proof_commitment);
        zero_2to4.push(zero);
        bip_2to4.insert(indices[position], bip);
    }
    transcript.absorb("dkg/proofs-commitments", &proofs_commitments);
    transcript.absorb("dkg/zero-2to4", &zero_2to4);
    transcript.absorb("dkg/bip-2to4", &bip_2to4);

    let mut zero_3to4: Vec<Vec<TransmitInitZeroSharePhase3to4>> = Vec::new();
    let mut mul_3to4: Vec<Vec<TransmitInitMulPhase3to4<C>>> = Vec::new();
    let mut bip_3to4: BTreeMap<PartyIndex, BroadcastDerivationPhase3to4> = BTreeMap::new();
    for (position, session) in sessions.iter_mut().enumerate() {
        let (zero, mul, bip) = session.phase3().unwrap();
        zero_3to4.push(zero);
        mul_3to4.push(mul);
        bip_3to4.insert(indices[position], bip);
    }
    transcript.absorb("dkg/zero-3to4", &zero_3to4);
    transcript.absorb("dkg/mul-3to4", &mul_3to4);
    transcript.absorb("dkg/bip-3to4", &bip_3to4);

    let mut parties: Vec<Party<C>> = Vec::new();
    for (position, session) in sessions.into_iter().enumerate() {
        let receiver = indices[position];
        let (party, package) = session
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
        transcript.absorb("dkg/package", &package);
        parties.push(party);
    }
    transcript.absorb("dkg/parties", &parties);

    parties
}

fn sign<C: DklsCurve>(transcript: &mut Transcript, parties: &[Party<C>])
where
    C::Scalar: Serialize,
    C::AffinePoint: Serialize,
{
    let indices: Vec<PartyIndex> = parties.iter().map(|party| party.party_index).collect();

    let mut sessions: Vec<SignSession<'_, C>> = Vec::new();
    let mut round1: Vec<Vec<TransmitPhase1to2>> = Vec::new();
    for party in parties {
        let data = SignData {
            sign_id: vec![9u8; 32],
            counterparties: indices
                .iter()
                .copied()
                .filter(|&index| index != party.party_index)
                .collect(),
            message_hash: vec![0x5a; 32],
        };
        let (session, transmit) = SignSession::new(party, data).unwrap();
        sessions.push(session);
        round1.push(transmit);
    }
    transcript.absorb("sign/1to2", &round1);

    let mut round2: Vec<Vec<TransmitPhase2to3<C>>> = Vec::new();
    for (session, &index) in sessions.iter_mut().zip(&indices) {
        let received = addressed(&round1, |message| message.parties.receiver == index);
        round2.push(session.phase2(&received).unwrap());
    }
    transcript.absorb("sign/2to3", &round2);

    let mut broadcasts: Vec<Broadcast3to4<C>> = Vec::new();
    for (session, &index) in sessions.iter_mut().zip(&indices) {
        let received = addressed(&round2, |message| message.parties.receiver == index);
        broadcasts.push(session.phase3(&received).unwrap());
    }
    transcript.absorb("sign/3to4", &broadcasts);

    for session in sessions {
        let signature = session.phase4(&broadcasts, true).unwrap();
        transcript.absorb("sign/r", signature.r.as_slice());
        transcript.absorb("sign/s", signature.s.as_slice());
        transcript.absorb("sign/recovery-id", &signature.recovery_id);
    }
}

fn key_generation_and_signing_transcript<C: DklsCurve>() -> String
where
    C::Scalar: Serialize,
    C::AffinePoint: Serialize,
{
    let mut transcript = Transcript(Sha256::new());
    let parties = generate_key::<C>(&mut transcript);
    sign::<C>(&mut transcript, &parties);
    transcript.finish()
}

#[test]
fn test_secp256k1_transcript_matches_v0_6_2() {
    assert_eq!(
        key_generation_and_signing_transcript::<k256::Secp256k1>(),
        "bb58859e0b4e0a293f17540dc89378a9c38a91acd9949b67fe041aca6aaf0759"
    );
}

#[test]
fn test_secp256r1_transcript_matches_v0_6_2() {
    assert_eq!(
        key_generation_and_signing_transcript::<p256::NistP256>(),
        "c2c530deda3290f8fb7f072a20a9eacf5bcbf446db0ca6bd53b76a9a458682ab"
    );
}
