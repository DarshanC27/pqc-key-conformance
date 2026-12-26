//! Read one file with the RustCrypto crates and print what they say. Usage: repro private|public|cert ML-DSA-65 < file.der
use ml_dsa::{MlDsa44, MlDsa65, MlDsa87, SigningKey, VerifyingKey};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem512, MlKem768, MlKem1024};
use pkcs8::{DecodePrivateKey, DecodePublicKey};
use std::io::Read;
use x509_cert::Certificate;
use x509_cert::der::{Decode, Encode};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut file = Vec::new();
    std::io::stdin().read_to_end(&mut file).unwrap();
    if args[1] == "cert" {
        match Certificate::from_der(&file) {
            Ok(c) => file = c.tbs_certificate().subject_public_key_info().to_der().unwrap(),
            Err(e) => return refused(e.to_string()),
        }
    }
    let result = match (args[1] == "private", args[2].as_str()) {
        (true, "ML-DSA-44") => SigningKey::<MlDsa44>::from_pkcs8_der(&file).map(drop).map_err(|e| e.to_string()),
        (true, "ML-DSA-65") => SigningKey::<MlDsa65>::from_pkcs8_der(&file).map(drop).map_err(|e| e.to_string()),
        (true, "ML-DSA-87") => SigningKey::<MlDsa87>::from_pkcs8_der(&file).map(drop).map_err(|e| e.to_string()),
        (true, "ML-KEM-512") => DecapsulationKey::<MlKem512>::from_pkcs8_der(&file).map(drop).map_err(|e| e.to_string()),
        (true, "ML-KEM-768") => DecapsulationKey::<MlKem768>::from_pkcs8_der(&file).map(drop).map_err(|e| e.to_string()),
        (true, _) => DecapsulationKey::<MlKem1024>::from_pkcs8_der(&file).map(drop).map_err(|e| e.to_string()),
        (_, "ML-DSA-44") => VerifyingKey::<MlDsa44>::from_public_key_der(&file).map(drop).map_err(|e| e.to_string()),
        (_, "ML-DSA-65") => VerifyingKey::<MlDsa65>::from_public_key_der(&file).map(drop).map_err(|e| e.to_string()),
        (_, "ML-DSA-87") => VerifyingKey::<MlDsa87>::from_public_key_der(&file).map(drop).map_err(|e| e.to_string()),
        (_, "ML-KEM-512") => EncapsulationKey::<MlKem512>::from_public_key_der(&file).map(drop).map_err(|e| e.to_string()),
        (_, "ML-KEM-768") => EncapsulationKey::<MlKem768>::from_public_key_der(&file).map(drop).map_err(|e| e.to_string()),
        (_, _) => EncapsulationKey::<MlKem1024>::from_public_key_der(&file).map(drop).map_err(|e| e.to_string()),
    };
    match result {
        Ok(()) => println!("accepted"),
        Err(e) => refused(e),
    }
}

fn refused(why: String) {
    println!("refused: {why}");
    std::process::exit(1);
}
