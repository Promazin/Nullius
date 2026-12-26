// Poseidon2-Schnorr signature verification over Grumpkin (BN254 embedded curve).
//
// Verification equation: s * G == R + e * PK
// where:
//   G  = Grumpkin generator
//   PK = (pk_x, pk_y)
//   R  = (r_x, r_y)
//   e  = Poseidon2([DOMAIN_SCHNORR, r_x, r_y, pk_x, pk_y, message])
//   s  = s_lo + 2^128 * s_hi (in Grumpkin's scalar field Fq)

use std::embedded_curve_ops::{
    EmbeddedCurvePoint,
    EmbeddedCurveScalar,
    fixed_base_scalar_mul,
    multi_scalar_mul,
};
use crate::poseidon2::hash_6;

global DOMAIN_SCHNORR: Field = 4;

pub fn verify_schnorr_signature(
    pk_x: Field,
    pk_y: Field,
    r_x: Field,
    r_y: Field,
    s_lo: Field,
    s_hi: Field,
    message: Field,
) -> bool {
    // Enforce 128-bit limbs on s so s_lo + 2^128 * s_hi is canonical.
    s_lo.assert_max_bit_size::<128>();
    s_hi.assert_max_bit_size::<128>();

    let pk = EmbeddedCurvePoint::new(pk_x, pk_y);
    let r = EmbeddedCurvePoint::new(r_x, r_y);

    if pk.is_infinite() | r.is_infinite() {
        false
    } else {
        // Explicit on-curve check for Grumpkin: y^2 == x^3 - 17
        let pk_on_curve = (pk_y * pk_y) == (pk_x * pk_x * pk_x - 17);
        let r_on_curve = (r_y * r_y) == (r_x * r_x * r_x - 17);
        if !pk_on_curve | !r_on_curve {
            false
        } else {
            let e = hash_6(DOMAIN_SCHNORR, r_x, r_y, pk_x, pk_y, message);
            let e_scalar = EmbeddedCurveScalar::from_field(e);
            let s_scalar = EmbeddedCurveScalar::new(s_lo, s_hi);

            let lhs = fixed_base_scalar_mul(s_scalar);
            let rhs = r + multi_scalar_mul([pk], [e_scalar]);
            lhs == rhs
        }
    }
}

#[test]
fn test_schnorr_verify_valid_and_tampered() {
    // Golden Grumpkin Poseidon2-Schnorr vector from Go (sk = 7, k = 11)
    let pk_x: Field = 0x0e602b9dd6a3e8d039a17f069add3f9c2a187a8f629a1de60a33a8067b9b2842;
    let pk_y: Field = 0x14cc8e83df1b5cbb163bd2c94005cb0707fe570def5a165242b1c1419cb014cb;
    let r_x: Field = 0x0c4020a2f4a3d44b1c4ed08e3e6155fa9a78154f5e2e5f8b29c69a1073e386fb;
    let r_y: Field = 0x0268f0b8f765135cdd2b41d4b2b6edf0c895be0c928e3a33cce66efb90420c66;

    // cred_hash = hash_6(1, 0x42, 1, 1700000000, 1800000000, 1)
    let msg: Field = hash_6(1, 0x42, 1, 1700000000, 1800000000, 1);
    let s_lo: Field = 0x000000000000000000000000000000002d49c066d116bfc8ec1580cd813cde94;
    let s_hi: Field = 0x000000000000000000000000000000002fd255b63d8883f0089badeba8467d45;

    assert(verify_schnorr_signature(pk_x, pk_y, r_x, r_y, s_lo, s_hi, msg));
    // Tampered message must fail
    assert(!verify_schnorr_signature(pk_x, pk_y, r_x, r_y, s_lo, s_hi, msg + 1));
    // Tampered s must fail
    assert(!verify_schnorr_signature(pk_x, pk_y, r_x, r_y, s_lo + 1, s_hi, msg));
}
