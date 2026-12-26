//! Read one file with the RustCrypto crates and print what they say. Usage: repro private|public|cert ML-DSA-65 < file.der
//! Or write a new private key the way they do it unless told otherwise: repro write ML-DSA-65 > file.der
use ml_dsa::{MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signature, SigningKey, VerifyingKey};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem512, MlKem768, MlKem1024};
use pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey};
use std::io::{Read, Write};
use x509_cert::Certificate;
use x509_cert::der::{Decode, Encode};

fn random<const N: usize>() -> [u8; N] {
    let mut seed = [0; N];
    std::fs::File::open("/dev/urandom").unwrap().read_exact(&mut seed).unwrap();
    seed
}

/// For a certificate that was signed with its own key: the signature must verify. The crates have no function that does this in one step.
fn check<P: MlDsaParams>(key: VerifyingKey<P>, signed: &Option<(Vec<u8>, Vec<u8>)>) -> Result<(), String> {
    match signed {
        None => Ok(()),
        Some((part, signature)) => match Signature::<P>::try_from(signature.as_slice()) {
            Ok(s) if key.verify_with_context(part, b"", &s) => Ok(()),
            _ => Err("the signature does not verify".into()),
        },
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args[1] == "write" {
        let file = match args[2].as_str() {
            "ML-DSA-65" => SigningKey::<MlDsa65>::from_seed(&random::<32>().into()).to_pkcs8_der(),
            _ => DecapsulationKey::<MlKem768>::from_seed(random::<64>().into()).to_pkcs8_der(),
        };
        return std::io::stdout().write_all(file.unwrap().as_bytes()).unwrap();
    }
    let mut signed = None;
    let mut file = Vec::new();
    std::io::stdin().read_to_end(&mut file).unwrap();
    if args[1] == "cert" {
        match Certificate::from_der(&file) {
            Ok(c) => {
                file = c.tbs_certificate().subject_public_key_info().to_der().unwrap();
                signed = Some((c.tbs_certificate().to_der().unwrap(), c.signature().as_bytes().unwrap_or(&[]).to_vec()));
            }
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
        (_, "ML-DSA-44") => VerifyingKey::<MlDsa44>::from_public_key_der(&file).map_err(|e| e.to_string()).and_then(|k| check(k, &signed)),
        (_, "ML-DSA-65") => VerifyingKey::<MlDsa65>::from_public_key_der(&file).map_err(|e| e.to_string()).and_then(|k| check(k, &signed)),
        (_, "ML-DSA-87") => VerifyingKey::<MlDsa87>::from_public_key_der(&file).map_err(|e| e.to_string()).and_then(|k| check(k, &signed)),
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
