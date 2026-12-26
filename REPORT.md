# Where do crypto libraries disagree about the same post-quantum key file?

## The question

RFC 9881 and RFC 9935 say how ML-DSA and ML-KEM keys are stored in files and certificates. A private key may be stored in three ways: as a short seed, as the expanded key, or as both. Six readers get the same bytes. Where do they disagree, and is each disagreement a bug, an allowed choice, or an unclear rule in the standard?

## The short answer

They disagree often, and almost never because one of them breaks a rule. On 393 of 840 files the readers gave different verdicts. 36 of the files are valid and unchanged, and all others carry one named change. The disagreements come down to 24 findings:

| Label | Findings | What it means |
|---|---|---|
| Bug | 1 | The library breaks a sentence that tells the reader what to do, or returns a key that isn't in the file |
| Allowed choice | 7 | A sentence with SHOULD, should or MAY leaves it to the library |
| Unclear rule | 16 | The standard says how the file must look, and not what a reader must do with a file that breaks the rule |

Most of the unclear cases have one reason. The RFCs say what a file MUST look like. They rarely say that a reader MUST refuse a file that looks different. Strict and lenient libraries can both point to the text.

## How it was measured

1. **Starting files.** 36 valid files: private keys in four forms, public keys and certificates, for ML-DSA-44, 65 and 87 and ML-KEM-512, 768 and 1024. The keys come from the example seed in the RFCs. The 24 key files equal the ones printed in the RFCs, byte for byte. The certificates are our own. An ML-DSA certificate signs itself. An ML-KEM certificate is signed by an ML-DSA-65 key that isn't in the file.
2. **One change.** An editor knows 66 named changes, and one that changes nothing. It makes one, repairs the lengths around it, and leaves everything else alone. Each change is tried on every file it fits: 840 files, 36 of them unchanged.
3. **Same bytes for all.** A dispatcher sends each file to every reader over TCP, with a limit of 5 seconds. Each reader runs in its own container on an internal network. OpenSSL is asked three times: with default settings, with `prefer_seed=no`, and with `retain_seed=no`.
4. **Load, then use.** A reader loads the file and uses the key once. A private key signs and verifies, or encrypts and decrypts. It returns its verdict, the step it reached, and the SHA-256 of the public key bytes.
5. **Compare.** Different verdicts are flagged. Equal verdicts with different fingerprints are flagged separately.
6. **Cut down.** For each disagreement the minimiser tries smaller sets of changes, and keeps the smallest one that gives the same answers.
7. **Read the rule.** Each finding was compared with the text of the standards. The label is a judgement that rests on the quoted sentences. The program doesn't work it out. The quotes are in [rules/rules.yaml](rules/rules.yaml). `python run.py quotes` compares them with the published RFCs word for word. The quotes from FIPS 203 and 204 were checked in the same way against the text of the PDF files.

Two states are kept apart from a refusal. "No answer" means that a reader said nothing in time. "Not supported" means that the library also refuses the unchanged file of the same kind, size and form, so it has no opinion about the change.

The strict reader is our own. It was written from the text of the RFCs, and refuses every file that breaks a sentence we found. It isn't a sixth library, and it isn't always right. It is there to show which rule a file breaks.

## Results

### The one bug

**[F01](docs/findings/F01.md): Go loads a different key than the one in the file.** If the bit string of an ML-DSA public key claims one unused bit, Go 1.27.5 moves all bits one place to the right and accepts the result as the key. RFC 9881 says that the bit string contains the raw bytes of the key. The other libraries refuse. We see no way to attack anyone with it: whoever writes the file could just as well put another key in it.

### What was known before, tried again

It was known that OpenSSL can be told to use the expanded half of a private key file and to skip the comparison with the seed. OpenSSL 3.5.10 still does this for ML-DSA ([F02](docs/findings/F02.md)). By default it refuses such a file, and so do Bouncy Castle 1.87 and the strict reader. RFC 9881 says that the recipient SHOULD compare the two, so the setting is allowed.

For ML-KEM the same setting does something else ([F03](docs/findings/F03.md)). OpenSSL still compares the second half of the seed with the key. A file whose whole seed belongs to another key is refused. Only if that second half matches does it load. The manual says that the seed is ignored. RFC 9935 prints a file of this kind as its first example of a bad private key.

Python cryptography 51.0.1 avoids the question. It doesn't read files that hold both halves.

### Even unchanged files don't open everywhere

Each library wrote a new private key with default settings, and all of them tried to open it:

| Written by | Algorithm | Form | Bytes | OpenSSL | Bouncy Castle | Go | RustCrypto | Python cryptography |
|---|---|---|---|---|---|---|---|---|
| OpenSSL | ML-DSA-65 | seed and expanded key | 4,098 | opens | opens | fails | fails | fails |
| OpenSSL | ML-KEM-768 | seed and expanded key | 2,498 | opens | opens | no ML-KEM | fails | fails |
| Bouncy Castle | ML-DSA-65 | seed and expanded key | 4,098 | opens | opens | fails | fails | fails |
| Bouncy Castle | ML-KEM-768 | seed and expanded key | 2,498 | opens | opens | no ML-KEM | fails | fails |
| Go | ML-DSA-65 | seed | 54 | opens | opens | opens | opens | opens |
| RustCrypto | ML-DSA-65 | seed | 54 | opens | opens | opens | opens | opens |
| RustCrypto | ML-KEM-768 | seed | 86 | opens | opens | no ML-KEM | opens | opens |
| Python cryptography | ML-DSA-65 | seed | 54 | opens | opens | opens | opens | opens |
| Python cryptography | ML-KEM-768 | seed | 86 | opens | opens | no ML-KEM | opens | opens |

Only the seed-only form opens in every library that has the algorithm. This isn't a rule being broken. RFC 9881 says that "some may want to use and retain the seed and others may only support expanded private keys." Go's certificate package has no ML-KEM, and Python cryptography has no ML-KEM-512.

### All findings

| Finding | Label |
|---|---|
| [F01](docs/findings/F01.md) Go loads a different key than the one in the file | Bug |
| [F02](docs/findings/F02.md) With one setting, OpenSSL loads two halves that don't match | Allowed choice |
| [F03](docs/findings/F03.md) For ML-KEM the same setting still compares half of the seed | Allowed choice |
| [F04](docs/findings/F04.md) Three libraries ignore the public key stored next to the private key | Allowed choice |
| [F05](docs/findings/F05.md) Bouncy Castle reads seeds that carry the wrong tag | Allowed choice |
| [F06](docs/findings/F06.md) OpenSSL and Bouncy Castle still read keys without an inner tag | Allowed choice |
| [F07](docs/findings/F07.md) Bouncy Castle loads ML-KEM keys whose parts don't belong together | Allowed choice |
| [F08](docs/findings/F08.md) Version 2 without a public key is accepted by most | Allowed choice |
| [F09](docs/findings/F09.md) A label with parameters, where the standard wants none | Unclear rule |
| [F10](docs/findings/F10.md) One byte after the end of the file | Unclear rule |
| [F11](docs/findings/F11.md) An unknown field at the end of a private key | Unclear rule |
| [F12](docs/findings/F12.md) Private keys with BER lengths | Unclear rule |
| [F13](docs/findings/F13.md) Public keys with BER lengths | Unclear rule |
| [F14](docs/findings/F14.md) Certificates with BER lengths | Unclear rule |
| [F15](docs/findings/F15.md) A long length right around the key itself | Unclear rule |
| [F16](docs/findings/F16.md) Go doesn't look at the version number | Unclear rule |
| [F17](docs/findings/F17.md) A stored value that doesn't follow from the secret | Unclear rule |
| [F18](docs/findings/F18.md) A key usage that the standard forbids | Unclear rule |
| [F19](docs/findings/F19.md) NULL in both signature labels | Unclear rule |
| [F20](docs/findings/F20.md) Two signature labels that aren't the same | Unclear rule |
| [F21](docs/findings/F21.md) TRUE and FALSE written in a way DER doesn't allow | Unclear rule |
| [F22](docs/findings/F22.md) A signature with an unused bit | Unclear rule |
| [F23](docs/findings/F23.md) A public key wrapped once more | Unclear rule |
| [F24](docs/findings/F24.md) Extensions in a certificate that says version 1 | Unclear rule |

### Libraries that disagree with themselves

Three libraries treat ML-DSA and ML-KEM differently, although the two RFCs say the same:

- RustCrypto refuses parameters in the algorithm label for ML-DSA and accepts them for ML-KEM ([F09](docs/findings/F09.md)).
- Bouncy Castle unwraps a public key that is wrapped once too often for ML-DSA and refuses it for ML-KEM ([F23](docs/findings/F23.md)).
- OpenSSL with `prefer_seed=no` ignores the seed for ML-DSA and compares half of it for ML-KEM ([F03](docs/findings/F03.md)).

### Random mixes

104,693 mixes of two to four changes ran in 11 minutes. Every line was saved as it came, in [results/random.jsonl.gz](results/random.jsonl.gz).

- 18,272 mixes made the readers disagree. The minimiser cut 14,114 of them to a single change, and every one of those is among the 24 findings. The other 4,158 need two or more changes, because each change is refused by other libraries.
- In 101,972 mixes every library did what the single changes predict.
- In 1,338 mixes one change undid or replaced another.
- In 1,383 mixes changes were judged differently together than alone. The most frequent ones are `parameters-null` with `parameters-string` (private, 132 times); `parameters-null` with `parameters-string` (public, 76 times); `private-key-in-pieces` with `seed-tag-explicit` (private, 39 times).
- No reader fell silent, and no file was accepted as two different keys.

### Checked with the libraries' own tools

A reader of ours could be wrong about its library. So each library's own command, or a program of a few lines that calls only its public functions, read the 51 smallest files again. 305 of 307 answers were the same. The other 2 come from `openssl verify`, which also checks the key usage.

This check found a mistake of ours before the final run. Our RustCrypto reader refused a certificate that the library itself accepts. It was corrected, and everything was measured again.

## What was left out

- One hour of random mixes was planned. The run was cut to 11 minutes.
- The RFCs print seven private keys that are wrong on purpose. Three of our changed files equal them byte for byte, and a test checks this. The other four are covered with files that have the same kind of mistake in another byte.
- Encrypted private keys, PKCS #12 files, certificate requests and revocation lists weren't tried.
- Only the ML-DSA and ML-KEM code of the libraries was tried. Some of the findings, such as F01 and F10, are about shared code and may show up with RSA or elliptic curve keys as well. We didn't check.

## Limits

- One version of each library was tested, on one day, on x86-64 Linux in containers.
- Settings other than the two OpenSSL switches weren't tried.
- The labels are our reading of the standards. X.690, which defines BER and DER, wasn't available to us, so no finding rests on it.
- Certificates are loaded, and a certificate that signs itself has its signature checked. Building a chain, names, dates and revocation are out of scope.
- The certificate crates of RustCrypto have no function that checks a signature. Our reader joins two crates to do it, so the answers about signed certificates are partly ours.
- A longer random run may find more.
- 2 findings are held back until the maintainers have been told.

## Next steps

- Tell the maintainers about the bug and the findings that are held back.
- Ask the authors of the RFCs whether readers should refuse parameters, bytes after the end, and BER in plain files.
- Add encrypted private keys, PKCS #12 files and the composite keys that combine a classical and a post-quantum algorithm.
- Run the grid again for each new version of a library, and show what changed.

## Versions

| Reader | Version |
|---|---|
| OpenSSL | 3.5.10 |
| Bouncy Castle | 1.87 (Java 21.0.13.1) |
| Go | 1.27.5 |
| RustCrypto | ml-dsa 0.1.3, ml-kem 0.3.8, pkcs8 0.11.0, x509-cert 0.3.2 |
| Python cryptography | 51.0.1 (OpenSSL 4.1.1 1 Dec 2026) |
| Strict reader | 1.0 (dilithium-py 1.5.1, kyber-py 1.2.0) |

Saved run of 2026-12-26. The single changes took 43 seconds.
