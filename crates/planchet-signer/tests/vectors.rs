#![cfg(feature = "verify")]
use planchet_primitives::Sighash;
use planchet_signer::{EcdsaSignature, Error, PublicKey, verify_historical, verify_prehash};

fn hex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

// Independent C2SP/Wycheproof secp256k1/SHA256 vectors. The digest literals are
// SHA256(message), precomputed outside this implementation. This protects the
// prehash boundary, DER strictness, curve/scalar validation and high-S policy.
#[test]
fn wycheproof_prehash_and_strict_der() {
    let data: serde_json::Value =
        serde_json::from_str(include_str!("data/wycheproof.json")).unwrap();
    for case in data["tests"].as_array().unwrap() {
        let public_key = PublicKey::from_sec1_bytes(&hex(case["key"].as_str().unwrap())).unwrap();
        let digest =
            Sighash::from_wire_bytes(hex(case["digest"].as_str().unwrap()).try_into().unwrap());
        let signature = EcdsaSignature::from_der(&hex(case["der"].as_str().unwrap()));
        let result = signature
            .as_ref()
            .map_err(|_| Error::InvalidDer)
            .and_then(|sig| verify_historical(&public_key, digest, sig));
        match case["result"].as_str().unwrap() {
            "valid" => {
                assert!(
                    result.is_ok(),
                    "tcId {} {}: {result:?}",
                    case["tcId"],
                    case["comment"]
                );
                let signature = signature.unwrap();
                assert_eq!(
                    verify_prehash(&public_key, digest, &signature).is_ok(),
                    signature.is_low_s()
                );
                // Mathematical verification never rewrites original DER.
                assert_eq!(signature.as_der(), hex(case["der"].as_str().unwrap()));
            }
            "invalid" => assert!(result.is_err(), "tcId {} {}", case["tcId"], case["comment"]),
            "acceptable" => {
                // Wycheproof's acceptable legacy encodings are deliberately
                // outside our documented strict-DER policy.
                if signature.is_ok() {
                    assert!(result.is_ok(), "tcId {}", case["tcId"]);
                }
            }
            other => panic!("unexpected vector classification {other}"),
        }
    }
}

#[test]
fn rejects_malformed_off_curve_and_hybrid_keys() {
    for key in [
        vec![],
        vec![2; 32],
        vec![4; 33],
        vec![6; 65],
        vec![7; 65],
        vec![0; 65],
    ] {
        assert!(PublicKey::from_sec1_bytes(&key).is_err());
    }
    let mut out_of_field = vec![0xff; 33];
    out_of_field[0] = 2;
    assert!(PublicKey::from_sec1_bytes(&out_of_field).is_err());
}

#[test]
fn rejects_valid_hybrid_keys_while_preserving_canonical_encodings() {
    let mut key = hex(
        "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
    );
    for prefix in [6, 7] {
        if prefix == 7 {
            key[33..].copy_from_slice(&hex(
                "b7c52588d95c3b9aa25b0403f1eef75702e84bb7597aabe663b82f6f04ef2777",
            ));
        }
        key[0] = 4;
        let uncompressed = PublicKey::from_sec1_bytes(&key).unwrap();
        assert_eq!(uncompressed.as_bytes(), key);
        let mut compressed = key[..33].to_vec();
        compressed[0] = prefix - 4;
        assert_eq!(
            PublicKey::from_sec1_bytes(&compressed).unwrap().as_bytes(),
            compressed
        );
        key[0] = prefix;
        assert_eq!(planchet_crypto::validate_k256_public_key(&key), Ok(()));
        assert_eq!(
            PublicKey::from_sec1_bytes(&key),
            Err(Error::InvalidPublicKey)
        );
    }
}
