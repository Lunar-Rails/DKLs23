//! Threshold ECDSA on NIST P-521: key generation, signing and verification,
//! and the parts of the core that depend on the size of the curve.

mod common;

use common::{generate_key, sign, Wire};
use dkls23_secp521r1::curve::scalar_len;
use dkls23_secp521r1::protocols::re_key::re_key;
use dkls23_secp521r1::protocols::signature::EcdsaSignature;
use dkls23_secp521r1::protocols::signing::verify_ecdsa_signature;
use dkls23_secp521r1::protocols::{AbortReason, Parameters, PartyIndex};
use dkls23_secp521r1::utilities::hashes::{scalar_to_bytes, tagged_hash_as_scalar};
use dkls23_secp521r1::utilities::multiplication::L;
use dkls23_secp521r1::utilities::ot::extension::{
    batch_size, extended_batch_size, OTEDataToSender, OT_SECURITY,
};
use dkls23_secp521r1::utilities::rng;
use dkls23_secp521r1::{public_key_hex, Party};
use p521::ecdsa::signature::hazmat::PrehashVerifier;
use p521::ecdsa::signature::Verifier;
use p521::ecdsa::{Signature, VerifyingKey};
use p521::elliptic_curve::Field;
use p521::NistP521;
use sha2::{Digest, Sha256, Sha384, Sha512};

const MESSAGE: &[u8] = b"threshold ECDSA on NIST P-521";

fn index(party: u8) -> PartyIndex {
    PartyIndex::new(party).unwrap()
}

/// Shares of a random key, dealt in one place instead of generated.
fn dealt_parties(threshold: u8, share_count: u8) -> Vec<Party> {
    let parameters = Parameters::new(threshold, share_count).unwrap();
    let secret_key = p521::Scalar::random(&mut rng::get_rng());
    let (parties, _) =
        re_key::<NistP521>(&parameters, b"dealt key", &secret_key, None, public_key_hex);
    parties
}

fn pick<'a>(parties: &'a [Party], signing: &[u8]) -> Vec<&'a Party> {
    signing
        .iter()
        .map(|&party| &parties[usize::from(party) - 1])
        .collect()
}

fn sign_digest(signers: &[&Party], digest: &[u8]) -> EcdsaSignature {
    sign(signers, b"sign id", digest, false, &mut Wire::default()).unwrap()
}

fn verifies(party: &Party, digest: &[u8], signature: &EcdsaSignature) -> bool {
    verify_ecdsa_signature::<NistP521>(
        digest,
        &party.pk,
        &hex::encode(&signature.r),
        &hex::encode(&signature.s),
    )
}

/// Asks the RustCrypto verifier, which hashes the message with SHA-512
/// itself, as an ES512 verifier does.
fn es512_accepts(party: &Party, message: &[u8], signature: &EcdsaSignature) -> bool {
    let key = VerifyingKey::from_affine(party.pk).unwrap();
    let Ok(signature) = Signature::from_slice(&signature.to_bytes()) else {
        return false;
    };
    key.verify(message, &signature).is_ok()
}

#[test]
fn dealt_shares_sign_what_an_es512_verifier_accepts() {
    let digest = Sha512::digest(MESSAGE);

    for (threshold, share_count, signing) in [(2, 3, vec![1, 3]), (3, 5, vec![2, 4, 5])] {
        let parties = dealt_parties(threshold, share_count);
        let signature = sign_digest(&pick(&parties, &signing), &digest);

        assert_eq!(signature.r.len(), 66);
        assert_eq!(signature.s.len(), 66);
        assert!(verifies(&parties[0], &digest, &signature));
        assert!(es512_accepts(&parties[0], MESSAGE, &signature));
    }
}

#[test]
#[ignore = "key generation on P-521 takes minutes unoptimised: run with --release -- --include-ignored"]
fn generated_key_signs_what_an_es512_verifier_accepts() {
    let parties =
        generate_key::<NistP521>(2, 3, b"generated key", public_key_hex, &mut Wire::default());
    for party in &parties {
        assert_eq!(party.pk, parties[0].pk);
        assert_eq!(party.address, public_key_hex(&parties[0].pk));
    }

    let digest = Sha512::digest(MESSAGE);
    for signing in [[1, 3], [2, 3]] {
        let signature = sign_digest(&pick(&parties, &signing), &digest);

        assert!(verifies(&parties[0], &digest, &signature));
        assert!(es512_accepts(&parties[0], MESSAGE, &signature));
    }
}

#[test]
fn a_low_s_signature_verifies_too() {
    let parties = dealt_parties(2, 2);
    let digest = Sha512::digest(MESSAGE);

    let signature = sign(
        &pick(&parties, &[1, 2]),
        b"sign id",
        &digest,
        true,
        &mut Wire::default(),
    )
    .unwrap();

    assert!(verifies(&parties[0], &digest, &signature));
    assert!(es512_accepts(&parties[0], MESSAGE, &signature));
}

#[test]
fn another_message_signature_or_key_is_refused() {
    let parties = dealt_parties(2, 3);
    let digest = Sha512::digest(MESSAGE);
    let signature = sign_digest(&pick(&parties, &[1, 2]), &digest);

    let other_message = b"another message";
    assert!(!verifies(
        &parties[0],
        &Sha512::digest(other_message),
        &signature
    ));
    assert!(!es512_accepts(&parties[0], other_message, &signature));

    let mut tampered = signature.clone();
    tampered.s[65] ^= 1;
    assert!(!verifies(&parties[0], &digest, &tampered));
    assert!(!es512_accepts(&parties[0], MESSAGE, &tampered));

    let other_key = dealt_parties(2, 3);
    assert!(!verifies(&other_key[0], &digest, &signature));
    assert!(!es512_accepts(&other_key[0], MESSAGE, &signature));
}

#[test]
fn only_sha2_digests_are_signed() {
    let parties = dealt_parties(2, 2);
    let both = pick(&parties, &[1, 2]);

    for length in [0, 20, 31, 33, 65, 66] {
        let digest = vec![7u8; length];

        let abort = sign(&both, b"sign id", &digest, false, &mut Wire::default()).unwrap_err();
        assert_eq!(
            abort.reason,
            AbortReason::InvalidMessageHashLength { got: length }
        );
        assert!(!verify_ecdsa_signature::<NistP521>(
            &digest,
            &parties[0].pk,
            "",
            ""
        ));
    }

    let key = VerifyingKey::from_affine(parties[0].pk).unwrap();

    let sha256 = Sha256::digest(MESSAGE);
    let signature = sign_digest(&both, &sha256);
    assert!(verifies(&parties[0], &sha256, &signature));

    let sha384 = Sha384::digest(MESSAGE);
    let signature = sign_digest(&both, &sha384);
    assert!(verifies(&parties[0], &sha384, &signature));
    key.verify_prehash(
        &sha384,
        &Signature::from_slice(&signature.to_bytes()).unwrap(),
    )
    .unwrap();

    let sha512 = Sha512::digest(MESSAGE);
    let signature = sign_digest(&both, &sha512);
    key.verify_prehash(
        &sha512,
        &Signature::from_slice(&signature.to_bytes()).unwrap(),
    )
    .unwrap();
}

#[test]
fn a_serialized_party_still_signs() {
    let parties = dealt_parties(2, 3);
    let restored: Vec<Party> = parties
        .iter()
        .map(|party| postcard::from_bytes(&postcard::to_allocvec(party).unwrap()).unwrap())
        .collect();

    let digest = Sha512::digest(MESSAGE);
    let signature = sign_digest(&pick(&restored, &[1, 2]), &digest);

    assert!(es512_accepts(&parties[0], MESSAGE, &signature));
}

#[test]
fn a_derived_child_key_signs() {
    let parties = dealt_parties(2, 3);
    let children: Vec<Party> = parties
        .iter()
        .map(|party| party.derive_child(7, public_key_hex).unwrap())
        .collect();
    assert_ne!(children[0].pk, parties[0].pk);
    assert_eq!(children[0].pk, children[2].pk);

    let digest = Sha512::digest(MESSAGE);
    let signature = sign_digest(&pick(&children, &[1, 3]), &digest);

    assert!(es512_accepts(&children[0], MESSAGE, &signature));
    assert!(!es512_accepts(&parties[0], MESSAGE, &signature));
}

#[test]
fn ot_batch_follows_the_group_order() {
    assert_eq!(scalar_len::<NistP521>(), 66);
    assert_eq!(batch_size::<NistP521>(), 832);
    assert_eq!(extended_batch_size::<NistP521>(), 1040);
    assert_eq!(batch_size::<NistP521>() / OT_SECURITY, 4);

    assert_eq!(scalar_len::<k256::Secp256k1>(), 32);
    assert_eq!(batch_size::<k256::Secp256k1>(), 416);
    assert_eq!(batch_size::<k256::Secp256k1>() / OT_SECURITY, 2);

    let parties = dealt_parties(2, 2);
    assert_eq!(parties[0].mul_senders[&index(2)].public_gadget.len(), 832);
    assert_eq!(parties[1].mul_receivers[&index(1)].public_gadget.len(), 832);
}

#[test]
fn multiplication_shares_the_product() {
    let parties = dealt_parties(2, 2);
    let sender = &parties[0].mul_senders[&index(2)];
    let receiver = &parties[1].mul_receivers[&index(1)];
    let session_id = b"multiplication";

    let inputs: Vec<p521::Scalar> = (0..L)
        .map(|_| p521::Scalar::random(&mut rng::get_rng()))
        .collect();
    let (factor, kept, to_sender) = receiver.run_phase1(session_id).unwrap();
    let (sender_shares, to_receiver) = sender.run(session_id, &inputs, &to_sender).unwrap();
    let receiver_shares = receiver
        .run_phase2(session_id, &kept, &to_receiver)
        .unwrap();

    for position in 0..usize::from(L) {
        assert_eq!(
            sender_shares[position] + receiver_shares[position],
            inputs[position] * factor
        );
    }
}

/// The receiver's message is checked over four blocks of choice bits and
/// the noise. A change in any of the five is caught.
#[test]
fn a_changed_ot_extension_message_is_refused() {
    let parties = dealt_parties(2, 2);
    let sender = &parties[0].mul_senders[&index(2)];
    let receiver = &parties[1].mul_receivers[&index(1)];
    let session_id = b"multiplication";
    let inputs = vec![p521::Scalar::ONE; usize::from(L)];
    let block = usize::from(OT_SECURITY / 8);

    let (_, _, to_sender) = receiver.run_phase1(session_id).unwrap();
    assert!(sender.run(session_id, &inputs, &to_sender).is_ok());

    for changed_block in 0..5 {
        let mut changed = to_sender.clone();
        changed.u[0][changed_block * block] ^= 1;

        let error = sender.run(session_id, &inputs, &changed).unwrap_err();
        assert!(error.description.contains("Consistency check failed"));
    }

    let mut short = to_sender.clone();
    short.u[0].pop();
    let error = sender.run(session_id, &inputs, &short).unwrap_err();
    assert!(error.description.contains("incorrect dimensions"));
}

#[test]
fn ot_extension_message_survives_serialization() {
    let parties = dealt_parties(2, 2);
    let receiver = &parties[1].mul_receivers[&index(1)];

    let (_, _, sent) = receiver.run_phase1(b"multiplication").unwrap();
    let received: OTEDataToSender =
        postcard::from_bytes(&postcard::to_allocvec(&sent).unwrap()).unwrap();

    assert_eq!(received.nonce, sent.nonce);
    assert_eq!(received.u, sent.u);
    assert_eq!(received.verify_x, sent.verify_x);
    assert_eq!(received.verify_t, sent.verify_t);
    assert!(received.u.iter().all(|row| row.len() == 130));
}

/// A scalar made from a hash is spread over the whole 521 bits. A SHA-256
/// output would leave the first 34 bytes at zero.
#[test]
fn a_hash_to_scalar_fills_the_field() {
    let scalar = |tag: &[u8], counter: u8| {
        scalar_to_bytes::<NistP521>(&tagged_hash_as_scalar::<NistP521>(tag, &[&[counter]]))
    };

    assert_eq!(scalar(b"tag", 0), scalar(b"tag", 0));
    assert_ne!(scalar(b"tag", 0), scalar(b"tag", 1));
    assert_ne!(scalar(b"tag", 0), scalar(b"another tag", 0));

    let samples: Vec<Vec<u8>> = (0..64).map(|counter| scalar(b"tag", counter)).collect();
    assert!(samples.iter().all(|sample| sample.len() == 66));
    assert!(samples
        .iter()
        .all(|sample| sample[1..34].iter().any(|&byte| byte != 0)));

    let top_bit_set = samples.iter().filter(|sample| sample[0] == 1).count();
    assert!((16..=48).contains(&top_bit_set));
}
