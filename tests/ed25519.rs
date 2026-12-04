//! The Ed25519 encodings the services and stored device keys depend on,
//! pinned to RFC 8032's test vectors: a 32-byte seed gives the same public
//! key and the same 64-byte signature, whatever ed25519-dalek version.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn rfc_8032_vectors_sign_and_verify_byte_for_byte() {
    // RFC 8032, section 7.1, tests 1 to 3.
    let vectors = [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    ];
    for (seed, public, message, signature) in vectors {
        let key = SigningKey::from_bytes(&hex(seed).try_into().unwrap());
        assert_eq!(key.verifying_key().to_bytes().to_vec(), hex(public));
        let sig = key.sign(&hex(message));
        assert_eq!(sig.to_bytes().to_vec(), hex(signature));
        let public = VerifyingKey::from_bytes(&hex(public).try_into().unwrap()).unwrap();
        let parsed = Signature::from_slice(&hex(signature)).unwrap();
        public.verify_strict(&hex(message), &parsed).unwrap();
        let mut bad = hex(signature);
        bad[0] ^= 1;
        assert!(
            public
                .verify_strict(&hex(message), &Signature::from_slice(&bad).unwrap())
                .is_err()
        );
    }
}
