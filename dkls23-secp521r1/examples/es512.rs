//! Threshold ECDSA on NIST P-521, checked by an outside verifier.
//!
//! Three parties generate a key, two of them sign a message, and the example
//! writes the public key, the message and the signature where OpenSSL can
//! check them:
//!
//! ```sh
//! cargo run --release -p dkls23-secp521r1 --example es512 -- <directory>
//! openssl dgst -sha512 -verify <directory>/pubkey.pem \
//!     -signature <directory>/signature.der <directory>/message.bin
//! ```
//!
//! It runs the same ceremony on secp256k1 and prints what each one costs.

#[path = "../tests/common/mod.rs"]
mod common;

use std::error::Error;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use common::{generate_key, sign, Wire};
use dkls23_secp521r1::curve::DklsCurve;
use dkls23_secp521r1::protocols::signature::EcdsaSignature;
use dkls23_secp521r1::protocols::Party;
use dkls23_secp521r1::public_key_hex;
use p521::ecdsa::Signature;
use p521::pkcs8::{EncodePublicKey, LineEnding};
use p521::NistP521;
use serde::Serialize;
use sha2::{Digest, Sha256, Sha512};

const MESSAGE: &[u8] = b"threshold ECDSA on NIST P-521";
const THRESHOLD: u8 = 2;
const SHARE_COUNT: u8 = 3;

struct Cost {
    time: Duration,
    bytes: usize,
}

struct Ceremony<C: DklsCurve> {
    parties: Vec<Party<C>>,
    signature: EcdsaSignature,
    key_generation: Cost,
    signing: Cost,
}

fn run<C: DklsCurve>(digest: &[u8], address: fn(&C::AffinePoint) -> String) -> Ceremony<C>
where
    C::Scalar: Serialize,
    C::AffinePoint: Serialize,
{
    let mut wire = Wire::default();
    let started = Instant::now();
    let parties = generate_key::<C>(THRESHOLD, SHARE_COUNT, b"es512 example", address, &mut wire);
    let key_generation = Cost {
        time: started.elapsed(),
        bytes: wire.bytes,
    };

    let mut wire = Wire::default();
    let started = Instant::now();
    let signature = sign(
        &[&parties[0], &parties[2]],
        b"es512 example",
        digest,
        false,
        &mut wire,
    )
    .expect("the parties sign");
    let signing = Cost {
        time: started.elapsed(),
        bytes: wire.bytes,
    };

    Ceremony {
        parties,
        signature,
        key_generation,
        signing,
    }
}

fn print_row<C: DklsCurve>(curve: &str, ceremony: &Ceremony<C>) {
    println!(
        "{curve:<10} {:>12.2?} {:>14} {:>12.2?} {:>12} {:>10}",
        ceremony.key_generation.time,
        ceremony.key_generation.bytes,
        ceremony.signing.time,
        ceremony.signing.bytes,
        ceremony.signature.to_bytes().len(),
    );
}

fn main() -> Result<(), Box<dyn Error>> {
    let directory = PathBuf::from(
        std::env::args()
            .nth(1)
            .ok_or("usage: es512 <directory for the key, message and signature>")?,
    );
    std::fs::create_dir_all(&directory)?;

    let p521 = run::<NistP521>(&Sha512::digest(MESSAGE), public_key_hex);
    let k256 = run::<k256::Secp256k1>(&Sha256::digest(MESSAGE), |_| String::new());

    let public_key = p521::PublicKey::from_affine(p521.parties[0].pk)?;
    let signature = Signature::from_slice(&p521.signature.to_bytes())?;
    let public_key_file = directory.join("pubkey.pem");
    let message_file = directory.join("message.bin");
    let signature_file = directory.join("signature.der");
    std::fs::write(
        &public_key_file,
        public_key.to_public_key_pem(LineEnding::LF)?,
    )?;
    std::fs::write(&message_file, MESSAGE)?;
    std::fs::write(&signature_file, signature.to_der().as_bytes())?;

    println!(
        "{THRESHOLD}-of-{SHARE_COUNT} key, signed by parties 1 and 3. \
         Every party runs in this process, one after another.\n"
    );
    println!(
        "{:<10} {:>12} {:>14} {:>12} {:>12} {:>10}",
        "curve", "keygen time", "keygen bytes", "sign time", "sign bytes", "sig bytes"
    );
    print_row("secp256k1", &k256);
    print_row("P-521", &p521);
    println!(
        "\nopenssl dgst -sha512 -verify {} -signature {} {}",
        public_key_file.display(),
        signature_file.display(),
        message_file.display()
    );

    Ok(())
}
