# Conformance tester for post-quantum keys and certificates

It gives identical ML-DSA and ML-KEM key and certificate files to six readers, five crypto libraries and one strict reader, and reports where they disagree and what the standards say about it.

![A valid key gets one change, six readers get the same bytes, and every disagreement is cut down and compared with the standard](docs/architecture.svg)

## What it found

- On 393 of 840 files, most of them slightly wrong, the readers disagree. The disagreements come down to 24 findings: 1 bug, 7 choices that the standards allow, and 16 places where the standards don't say what a reader must do.
- The bug: Go 1.27.5 loads a public key whose bit string claims an unused bit, and returns a key with other bytes than the file. Go is the only one of the five libraries that accepts it.
- A new private key written by OpenSSL or Bouncy Castle with default settings can't be opened by Go, RustCrypto or Python cryptography. These three read a private key only as a seed, and OpenSSL and Bouncy Castle write the expanded key as well.
- 104,693 random mixes of two to four changes ran in 11 minutes. There was no crash, and no file that two libraries accepted as two different keys.

[Results with every finding](https://darshanc27.github.io/post-quantum-lab/pqc-key-conformance/results.html) · [The same as a picture story](https://darshanc27.github.io/post-quantum-lab/pqc-key-conformance/story.html) · [Full report](REPORT.md)

## Run it

You need Docker and Python 3. Nothing else is installed on your computer.

```
python run.py quick     two sizes and one minute of random mixes, saved in results/work/
python run.py tests     only the tests
python run.py           everything, about 25 minutes once the images exist
python run.py report    make the pages again from the saved results
python run.py quotes    compare every quote in the rule table with the published RFCs
```

The first start builds six images, which takes 5 to 15 minutes. If your antivirus or proxy signs web traffic again, set `EXTRA_CA_CERT` to its certificate file.

## How it works

The numbers are the ones in the picture.

1. Valid keys and certificates are the starting files. The keys come from the example seed in the RFCs, and the 24 key files equal the ones printed there.
2. The DER editor makes one named change, for example "the seed belongs to another key", and repairs the lengths around it.
3. The dispatcher sends the same bytes to every reader, with a limit of 5 seconds. The readers run in their own containers on a network without a way out.
4. Each reader loads the file, uses the key once, and returns its verdict, the step it reached and a fingerprint of the public key.
5. The comparator looks for different verdicts, and separately for libraries that accept the file and end up with different keys.
6. The minimiser cuts each case to the smallest set of changes that gives the same answers.
7. Each finding is compared with the text of the standards: bug, allowed choice or unclear rule.

A reader that says nothing is recorded as "no answer". A library that can't read the unchanged file either is recorded as "not supported". Neither counts as a refusal.

## Tests

`python run.py tests` runs 28 tests and saves [results/tests.txt](results/tests.txt). They include planted faults: a reader that accepts everything, one that returns a wrong key, one that hangs, one that breaks off, a container that is stopped and one that is frozen.

## Limits

- One version of each library was tested, with default settings apart from two OpenSSL switches.
- The labels are our reading of the standards. The deciding sentences are quoted, so you can check them.
- A certificate is loaded and its own signature is checked. No chain is built, and no name or date is checked.
- 2 findings are held back until the maintainers have been told.

## Layout

| Path | What it is |
|---|---|
| [run.py](run.py) | Builds the images, starts the readers, runs every step |
| [readers/](readers) | One folder for each reader, with its Dockerfile and a short program that tries one file |
| [tester/](tester) | Starting files, DER editor, dispatcher, comparator, minimiser, findings and report |
| [rules/](rules) | The quoted rules, the findings with their labels, and the quote checker |
| [tests/](tests) | The tests and the readers with a planted fault |
| [results/](results) | Every answer of every reader, the smallest file for each finding, and what the libraries' own tools said |
| [docs/findings/](docs/findings) | One page for each finding |

The files in `results/cases` hold test keys made from the public example seed in the RFCs. Never use them for anything else.

## Standards and credits

RFC 9881 (ML-DSA in X.509), RFC 9935 (ML-KEM in X.509), RFC 5958 (private key files), RFC 5280 (certificates), RFC 7468 (text form), FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA).

The readers use OpenSSL, Bouncy Castle, Go, the RustCrypto crates and Python cryptography. The strict reader takes its mathematics from dilithium-py and kyber-py. Each keeps its own licence. Nothing of them is copied into this repository.

## Licence

[MIT](LICENSE)
