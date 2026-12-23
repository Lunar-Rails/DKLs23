//! Trait abstraction for ECDSA curves supported by DKLs23.
//!
//! The [`DklsCurve`] supertrait bundles all `CurveArithmetic` bounds
//! that the DKLs23 protocol requires. `k256::Secp256k1`, `p256::NistP256`
//! and `p521::NistP521` satisfy these bounds via the blanket impl below.

use elliptic_curve::array::typenum::Unsigned;
use elliptic_curve::array::Array;
use elliptic_curve::bigint::ArrayEncoding;
use elliptic_curve::ops::Reduce;
use elliptic_curve::point::AffineCoordinates;
use elliptic_curve::scalar::IsHigh;
use elliptic_curve::sec1::{FromSec1Point, ModulusSize, ToSec1Point};
use elliptic_curve::{CurveArithmetic, FieldBytesSize, PrimeCurve};
use ff::{Field, PrimeField};
use group::prime::{PrimeCurveAffine, PrimeGroup};
use group::CurveAffine;
use group::{Curve as GroupCurve, Group, GroupEncoding};
use hash2curve::MapToCurve;

/// RFC 9380 hash-to-curve, required by [`DklsCurve`].
pub use hash2curve::GroupDigest;

/// Marker trait bundling all elliptic-curve bounds needed by DKLs23.
///
/// Any curve implementing the RustCrypto `CurveArithmetic` + `PrimeCurve`
/// traits (with the right associated-type bounds) and RFC 9380
/// hash-to-curve ([`GroupDigest`]) automatically satisfies this via the
/// blanket impl.
///
/// The associated-type bounds in the supertrait ensure that callers get
/// `GroupEncoding`, `CurveAffine`, `Reduce`, `Field`, etc. for free
/// whenever they write `C: DklsCurve`.
///
/// The base OT uses [`GroupDigest`] to derive a point nobody knows the
/// discrete logarithm of. For `k256`, `p256` and `p521`, enable their
/// `group-digest` feature; without it the compiler reports that
/// `GroupDigest` is not implemented for the curve.
///
/// A curve whose scalars are longer than a SHA-256 output also hashes to
/// scalars with its RFC 9380 suite, which is what the
/// `Reduce<Array<u8, MapToCurve::Length>>` bound is for.
pub trait DklsCurve:
    CurveArithmetic<
        AffinePoint: GroupEncoding
                         + PrimeCurveAffine
                         + CurveAffine<
            Curve = <Self as CurveArithmetic>::ProjectivePoint,
            Scalar = <Self as CurveArithmetic>::Scalar,
        > + AffineCoordinates<FieldRepr = elliptic_curve::FieldBytes<Self>>,
        Scalar: Reduce<Self::Uint>
                    + Reduce<elliptic_curve::FieldBytes<Self>>
                    + Reduce<Array<u8, <Self as MapToCurve>::Length>>
                    + IsHigh
                    + Field
                    + PrimeField,
        ProjectivePoint: Group
                             + PrimeGroup
                             + GroupCurve<Affine = <Self as CurveArithmetic>::AffinePoint>,
    > + PrimeCurve
    + GroupDigest
    + Sized
    + 'static
{
}

/// Blanket impl: any curve satisfying the required bounds is a `DklsCurve`.
impl<C> DklsCurve for C
where
    C: CurveArithmetic + PrimeCurve + GroupDigest + Sized + 'static,
    C::Uint: ArrayEncoding,
    <C as CurveArithmetic>::AffinePoint: GroupEncoding
        + PrimeCurveAffine
        + CurveAffine<
            Curve = <C as CurveArithmetic>::ProjectivePoint,
            Scalar = <C as CurveArithmetic>::Scalar,
        > + AffineCoordinates<FieldRepr = elliptic_curve::FieldBytes<C>>
        + FromSec1Point<C>
        + ToSec1Point<C>,
    <C as CurveArithmetic>::Scalar: Reduce<C::Uint>
        + Reduce<elliptic_curve::FieldBytes<C>>
        + Reduce<Array<u8, <C as MapToCurve>::Length>>
        + IsHigh
        + Field
        + PrimeField,
    <C as CurveArithmetic>::ProjectivePoint:
        Group + PrimeGroup + GroupCurve<Affine = <C as CurveArithmetic>::AffinePoint>,
    FieldBytesSize<C>: ModulusSize,
{
}

/// Length in bytes of the canonical encoding of a scalar of `C`: 32 for
/// secp256k1 and P-256, 66 for P-521.
#[must_use]
pub fn scalar_len<C: CurveArithmetic>() -> usize {
    <FieldBytesSize<C> as Unsigned>::USIZE
}

/// Address derivation trait — implemented per curve-specific crate.
///
/// This allows different address schemes (Ethereum, NEO3, etc.)
/// without embedding chain-specific logic in the core library.
pub trait AddressScheme<C: DklsCurve> {
    fn compute_address(pk: &<C as CurveArithmetic>::AffinePoint) -> String;
}
