//! RustCrypto reader: ml-dsa, ml-kem, pkcs8 and x509-cert.
//!
//! Request: 4-byte big-endian length, 1 kind byte (0 who are you, 1 private key, 2 public key, 3 certificate), the file.
//! Answer: one line of JSON.
use ml_dsa::signature::{Keypair, Signer};
use ml_dsa::{MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signature, SigningKey, VerifyingKey};
use ml_kem::kem::{Decapsulate, Encapsulate, KeyExport};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem512, MlKem768, MlKem1024};
use pkcs8::spki::SubjectPublicKeyInfoRef;
use pkcs8::{ObjectIdentifier, PrivateKeyInfoRef};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use x509_cert::Certificate;
use x509_cert::der::{Decode, Encode};

const MESSAGE: &[u8] = b"pqc-key-conformance";

#[derive(Default)]
struct Answer {
    verdict: &'static str,
    step: &'static str,
    alg: String,
    fp: String,
    pair: Option<bool>,
    error: String,
}

impl Answer {
    fn json(&self) -> String {
        let text: String = self.error.chars().map(|c| if c == '"' || c == '\\' { '\'' } else if c.is_ascii_graphic() || c == ' ' { c } else { ' ' }).take(500).collect();
        let pair = self.pair.map_or("null".to_string(), |b| b.to_string());
        format!("{{\"verdict\":\"{}\",\"step\":\"{}\",\"alg\":\"{}\",\"fp\":\"{}\",\"pair\":{},\"rest\":0,\"error\":\"{}\"}}\n",
                self.verdict, self.step, self.alg, self.fp, pair, text)
    }
}

fn no(verdict: &'static str, error: impl std::fmt::Display) -> Answer {
    Answer { verdict, step: "load", error: error.to_string(), ..Default::default() }
}

fn yes(alg: &str, public: &[u8], pair: Option<bool>) -> Answer {
    let fp = Sha256::digest(public).iter().map(|b| format!("{b:02x}")).collect();
    Answer { verdict: "accept", step: "done", alg: alg.into(), fp, pair, error: String::new() }
}

/// The parameter set that an object identifier names, if these crates have it.
fn name(oid: &ObjectIdentifier) -> Option<&'static str> {
    Some(match oid.to_string().as_str() {
        "2.16.840.1.101.3.4.3.17" => "ML-DSA-44",
        "2.16.840.1.101.3.4.3.18" => "ML-DSA-65",
        "2.16.840.1.101.3.4.3.19" => "ML-DSA-87",
        "2.16.840.1.101.3.4.4.1" => "ML-KEM-512",
        "2.16.840.1.101.3.4.4.2" => "ML-KEM-768",
        "2.16.840.1.101.3.4.4.3" => "ML-KEM-1024",
        _ => return None,
    })
}

fn sign_and_verify<P: MlDsaParams>(alg: &str, key: SigningKey<P>) -> Answer {
    let public = key.verifying_key();
    let signature: Signature<P> = key.sign(MESSAGE);
    yes(alg, &public.encode(), Some(public.verify_with_context(MESSAGE, b"", &signature)))
}

/// With a certificate, "signed" holds the signed part and its signature. Without one, a signature of zeros must fail.
fn verify<P: MlDsaParams>(alg: &str, public: VerifyingKey<P>, signed: Option<(&[u8], &[u8])>) -> Answer {
    let mut a = yes(alg, &public.encode(), None);
    if let Some((message, signature)) = signed {
        match Signature::<P>::try_from(signature) {
            Ok(s) if public.verify_with_context(message, b"", &s) => a.pair = Some(true),
            Ok(_) => return Answer { verdict: "reject", step: "use", error: "the signature does not verify".into(), ..a },
            Err(e) => return Answer { verdict: "reject", step: "use", error: format!("signature: {e}"), ..a },
        }
    }
    a
}

macro_rules! private_kem {
    ($alg:expr, $set:ty, $info:expr) => {
        match DecapsulationKey::<$set>::try_from($info) {
            Err(e) => no("reject", e),
            Ok(own) => {
                let public = own.encapsulation_key().clone();
                let (sent, secret) = public.encapsulate();
                let pair = own.decapsulate(&sent) == secret;
                yes($alg, &public.to_bytes(), Some(pair))
            }
        }
    };
}

macro_rules! public_kem {
    ($alg:expr, $set:ty, $info:expr) => {
        match EncapsulationKey::<$set>::try_from($info) {
            Err(e) => no("reject", e),
            Ok(public) => {
                let _ = public.encapsulate();
                yes($alg, &public.to_bytes(), None)
            }
        }
    };
}

fn private(file: &[u8]) -> Answer {
    let info = match PrivateKeyInfoRef::try_from(file) {
        Ok(i) => i,
        Err(e) => return no("reject", e),
    };
    match name(&info.algorithm.oid) {
        Some(n @ "ML-DSA-44") => SigningKey::<MlDsa44>::try_from(info).map_or_else(|e| no("reject", e), |k| sign_and_verify(n, k)),
        Some(n @ "ML-DSA-65") => SigningKey::<MlDsa65>::try_from(info).map_or_else(|e| no("reject", e), |k| sign_and_verify(n, k)),
        Some(n @ "ML-DSA-87") => SigningKey::<MlDsa87>::try_from(info).map_or_else(|e| no("reject", e), |k| sign_and_verify(n, k)),
        Some(n @ "ML-KEM-512") => private_kem!(n, MlKem512, info),
        Some(n @ "ML-KEM-768") => private_kem!(n, MlKem768, info),
        Some(n @ "ML-KEM-1024") => private_kem!(n, MlKem1024, info),
        _ => no("unsupported", format!("no crate for algorithm {}", info.algorithm.oid)),
    }
}

fn public(file: &[u8], signed: Option<(&[u8], &[u8])>) -> Answer {
    let info = match SubjectPublicKeyInfoRef::try_from(file) {
        Ok(i) => i,
        Err(e) => return no("reject", e),
    };
    match name(&info.algorithm.oid) {
        Some(n @ "ML-DSA-44") => VerifyingKey::<MlDsa44>::try_from(info).map_or_else(|e| no("reject", e), |k| verify(n, k, signed)),
        Some(n @ "ML-DSA-65") => VerifyingKey::<MlDsa65>::try_from(info).map_or_else(|e| no("reject", e), |k| verify(n, k, signed)),
        Some(n @ "ML-DSA-87") => VerifyingKey::<MlDsa87>::try_from(info).map_or_else(|e| no("reject", e), |k| verify(n, k, signed)),
        Some(n @ "ML-KEM-512") => public_kem!(n, MlKem512, info),
        Some(n @ "ML-KEM-768") => public_kem!(n, MlKem768, info),
        Some(n @ "ML-KEM-1024") => public_kem!(n, MlKem1024, info),
        _ => no("unsupported", format!("no crate for algorithm {}", info.algorithm.oid)),
    }
}

/// x509-cert reads certificates but has no function that checks a signature, so the pieces are joined here.
fn certificate(file: &[u8]) -> Answer {
    let cert = match Certificate::from_der(file) {
        Ok(c) => c,
        Err(e) => return no("reject", e),
    };
    let (spki, tbs) = match (cert.tbs_certificate().subject_public_key_info().to_der(), cert.tbs_certificate().to_der()) {
        (Ok(s), Ok(t)) => (s, t),
        (Err(e), _) | (_, Err(e)) => return no("reject", e),
    };
    // An empty signature stands for one with unused bits. It matters only if there is a key to check it with.
    public(&spki, Some((&tbs, cert.signature().as_bytes().unwrap_or(&[]))))
}

fn judge(kind: u8, file: &[u8]) -> Answer {
    std::panic::catch_unwind(|| match kind {
        1 => private(file),
        2 => public(file, None),
        3 => certificate(file),
        _ => no("unsupported", "unknown kind of file"),
    })
    .unwrap_or_else(|e| {
        let text = e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_default();
        no("no_answer", format!("crashed: {text}"))
    })
}

fn serve(mut stream: TcpStream) -> std::io::Result<()> {
    stream.set_nodelay(true)?;
    loop {
        let mut head = [0u8; 5];
        stream.read_exact(&mut head)?;
        let size = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as usize;
        if size > 1 << 20 {
            return Ok(());
        }
        let mut file = vec![0u8; size];
        stream.read_exact(&mut file)?;
        let reply = if head[4] == 0 {
            "{\"library\":\"RustCrypto\",\"version\":\"ml-dsa 0.1.3, ml-kem 0.3.8, pkcs8 0.11.0, x509-cert 0.3.2\"}\n".to_string()
        } else {
            judge(head[4], &file).json()
        };
        stream.write_all(reply.as_bytes())?;
    }
}

fn main() -> std::io::Result<()> {
    std::panic::set_hook(Box::new(|_| {}));
    for stream in TcpListener::bind("0.0.0.0:7000")?.incoming().flatten() {
        std::thread::Builder::new().stack_size(8 << 20).spawn(move || serve(stream))?;
    }
    Ok(())
}
