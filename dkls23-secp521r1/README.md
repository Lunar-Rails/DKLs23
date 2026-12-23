# dkls23-secp521r1

DKLs23 threshold ECDSA on NIST P-521 (secp521r1). Experimental: a proof of
concept, not published, and no chain signs on this curve.

The signatures are plain ECDSA over P-521. Sign a SHA-512 digest and any
ES512 verifier accepts the result.

```sh
cargo test --release -p dkls23-secp521r1 -- --include-ignored
cargo run --release -p dkls23-secp521r1 --example es512 -- /tmp/es512
openssl dgst -sha512 -verify /tmp/es512/pubkey.pem \
    -signature /tmp/es512/signature.der /tmp/es512/message.bin
```

Use `--release`: P-521 arithmetic is slow unoptimised. The key generation
test takes about four minutes in a debug build, so it is `#[ignore]`d there.

`cargo run --release -p dkls23-secp521r1 --example costs` prints what each
primitive, phase and message costs on P-521 next to secp256k1.

## What differs from the 256-bit curves

`dkls23-core` reads these from the curve. On secp256k1 and P-256 every value
and every byte on the wire is what v0.6.2 produces.

| | secp256k1, P-256 | P-521 |
|---|---|---|
| Scalar | 32 bytes | 66 bytes |
| Hash to scalar | SHA-256, reduced | RFC 9380 `hash_to_field`, SHA-512 |
| OTs per multiplication | 416 | 832 |
| Blocks in the OT consistency check | 2 | 4 |
| Message hash | 32 bytes | 32, 48 or 64 bytes |
| `r`, `s` | 32 bytes each | 66 bytes each |

## What it does not do

The curve is the only part that got stronger. Commitments and transcripts are
still SHA-256, and the OT extension keeps its 128-bit design, so a key here is
about as strong as one on secp256k1, not stronger.

Refresh and repair are generic over the curve but are not tested on P-521.
BOLT 3 derivation refuses curves whose scalars are not 32 bytes.
