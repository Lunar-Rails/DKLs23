//! Runs every party of a ceremony in one process, for the tests and the
//! example.

#![allow(dead_code)]

use std::collections::BTreeMap;

use dkls23_secp521r1::curve::DklsCurve;
use dkls23_secp521r1::protocols::dkg::{
    BroadcastDerivationPhase2to4, BroadcastDerivationPhase3to4, ProofCommitment,
    TransmitInitMulPhase3to4, TransmitInitZeroSharePhase2to4, TransmitInitZeroSharePhase3to4,
};
use dkls23_secp521r1::protocols::dkg_session::DkgSession;
use dkls23_secp521r1::protocols::sign_session::SignSession;
use dkls23_secp521r1::protocols::signature::EcdsaSignature;
use dkls23_secp521r1::protocols::signing::{
    Broadcast3to4, SignData, TransmitPhase1to2, TransmitPhase2to3,
};
use dkls23_secp521r1::protocols::{Abort, Parameters, Party, PartyIndex};
use serde::Serialize;

/// Counts the bytes the parties put on the wire, postcard-encoded.
#[derive(Default)]
pub struct Wire {
    pub bytes: usize,
}

impl Wire {
    fn carry<T: Serialize>(&mut self, message: &T, receivers: usize) {
        let encoded = postcard::to_allocvec(message).expect("message serializes");
        self.bytes += receivers * encoded.len();
    }
}

fn addressed<T: Clone>(sent: &[Vec<T>], is_mine: impl Fn(&T) -> bool) -> Vec<T> {
    sent.iter()
        .flatten()
        .filter(|message| is_mine(message))
        .cloned()
        .collect()
}

/// Runs a distributed key generation among `share_count` parties.
pub fn generate_key<C: DklsCurve>(
    threshold: u8,
    share_count: u8,
    session_id: &[u8],
    address: fn(&C::AffinePoint) -> String,
    wire: &mut Wire,
) -> Vec<Party<C>>
where
    C::Scalar: Serialize,
    C::AffinePoint: Serialize,
{
    let parameters = Parameters::new(threshold, share_count).expect("valid parameters");
    let indices: Vec<PartyIndex> = (1..=share_count)
        .map(|index| PartyIndex::new(index).expect("nonzero index"))
        .collect();
    let peers = indices.len() - 1;
    let mut sessions: Vec<DkgSession<C>> = indices
        .iter()
        .map(|&index| DkgSession::new(parameters.clone(), index, session_id.to_vec()))
        .collect();

    let fragments: Vec<Vec<C::Scalar>> = sessions.iter().map(DkgSession::phase1).collect();
    for (sender, row) in fragments.iter().enumerate() {
        for (receiver, fragment) in row.iter().enumerate() {
            if sender != receiver {
                wire.carry(fragment, 1);
            }
        }
    }

    let mut proofs_commitments: Vec<ProofCommitment<C>> = Vec::new();
    let mut zero_2to4: Vec<Vec<TransmitInitZeroSharePhase2to4>> = Vec::new();
    let mut bip_2to4: BTreeMap<PartyIndex, BroadcastDerivationPhase2to4> = BTreeMap::new();
    for (position, session) in sessions.iter_mut().enumerate() {
        let received: Vec<C::Scalar> = fragments.iter().map(|row| row[position]).collect();
        let (proof_commitment, zero, bip) = session.phase2(&received).expect("phase 2");
        wire.carry(&proof_commitment, peers);
        zero.iter().for_each(|message| wire.carry(message, 1));
        wire.carry(&bip, peers);
        proofs_commitments.push(proof_commitment);
        zero_2to4.push(zero);
        bip_2to4.insert(indices[position], bip);
    }

    let mut zero_3to4: Vec<Vec<TransmitInitZeroSharePhase3to4>> = Vec::new();
    let mut mul_3to4: Vec<Vec<TransmitInitMulPhase3to4<C>>> = Vec::new();
    let mut bip_3to4: BTreeMap<PartyIndex, BroadcastDerivationPhase3to4> = BTreeMap::new();
    for (position, session) in sessions.iter_mut().enumerate() {
        let (zero, mul, bip) = session.phase3().expect("phase 3");
        zero.iter().for_each(|message| wire.carry(message, 1));
        mul.iter().for_each(|message| wire.carry(message, 1));
        wire.carry(&bip, peers);
        zero_3to4.push(zero);
        mul_3to4.push(mul);
        bip_3to4.insert(indices[position], bip);
    }

    let mut parties: Vec<Party<C>> = Vec::new();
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
                address,
            )
            .unwrap_or_else(|abort| {
                panic!("party {} aborted: {}", abort.index, abort.description())
            });
        parties.push(party);
    }

    parties
}

/// Runs a signing session among `signers` and returns the signature every
/// one of them assembled.
pub fn sign<C: DklsCurve>(
    signers: &[&Party<C>],
    sign_id: &[u8],
    message_hash: &[u8],
    normalize: bool,
    wire: &mut Wire,
) -> Result<EcdsaSignature, Abort>
where
    C::Scalar: Serialize,
    C::AffinePoint: Serialize,
{
    let indices: Vec<PartyIndex> = signers.iter().map(|party| party.party_index).collect();
    let peers = indices.len() - 1;

    let mut sessions: Vec<SignSession<'_, C>> = Vec::new();
    let mut round1: Vec<Vec<TransmitPhase1to2>> = Vec::new();
    for &party in signers {
        let data = SignData {
            sign_id: sign_id.to_vec(),
            counterparties: indices
                .iter()
                .copied()
                .filter(|&index| index != party.party_index)
                .collect(),
            message_hash: message_hash.to_vec(),
        };
        let (session, transmit) = SignSession::new(party, data)?;
        transmit.iter().for_each(|message| wire.carry(message, 1));
        sessions.push(session);
        round1.push(transmit);
    }

    let mut round2: Vec<Vec<TransmitPhase2to3<C>>> = Vec::new();
    for (session, &index) in sessions.iter_mut().zip(&indices) {
        let received = addressed(&round1, |message| message.parties.receiver == index);
        let transmit = session.phase2(&received)?;
        transmit.iter().for_each(|message| wire.carry(message, 1));
        round2.push(transmit);
    }

    let mut broadcasts: Vec<Broadcast3to4<C>> = Vec::new();
    for (session, &index) in sessions.iter_mut().zip(&indices) {
        let received = addressed(&round2, |message| message.parties.receiver == index);
        let broadcast = session.phase3(&received)?;
        wire.carry(&broadcast, peers);
        broadcasts.push(broadcast);
    }

    let mut signatures: Vec<EcdsaSignature> = Vec::new();
    for session in sessions {
        signatures.push(session.phase4(&broadcasts, normalize)?);
    }
    let signature = signatures.pop().expect("at least one signer");
    assert!(
        signatures.iter().all(|other| *other == signature),
        "the signers assembled different signatures"
    );

    Ok(signature)
}
