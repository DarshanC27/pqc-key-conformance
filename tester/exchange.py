"""Can the libraries open each other's files? Each one writes a new private key the way it does by default, and all of them try to read it.

run.py makes the files with the libraries' own tools at run time. They stay in results/work/, which Git ignores. Only the outcome is saved."""
import json
from pathlib import Path
from . import der, dispatch, files

WRITERS = {  # library: {algorithm: command in its image}
    "openssl": {a: f"openssl genpkey -algorithm {a} -outform DER" for a in ("ML-DSA-65", "ML-KEM-768")},
    "bouncycastle": {a: f"java Repro write {a}" for a in ("ML-DSA-65", "ML-KEM-768")},
    "go": {"ML-DSA-65": "repro write"},
    "rustcrypto": {a: f"repro write {a}" for a in ("ML-DSA-65", "ML-KEM-768")},
    "pyca": {a: f"python /app/repro.py write {a}" for a in ("ML-DSA-65", "ML-KEM-768")}}


def form(data):
    """Which of the three forms a private key file holds, and whether the public key is beside it."""
    fields = der.parse(data)[0].kids
    inner = fields[2].value
    name = {0x80: "seed", 0x04: "expanded", 0x30: "both"}.get(inner[0], "other")
    return name + ("+public" if any(f.tag in (b"\x81", b"\xa1") for f in fields[3:]) else "")


def run(folder):
    folder = Path(folder)
    d = dispatch.Dispatcher()
    d.wait(60)
    out = []
    for writer, made in WRITERS.items():
        for alg in made:
            data = (Path("results/work/exchange") / f"{writer}.{alg}.der").read_bytes()
            answers = d.ask(files.KINDS["private"], data)
            out.append({"writer": writer, "alg": alg, "bytes": len(data), "form": form(data), "opens": {r: a["verdict"] == "accept" for r, a in answers.items()}})
            print(f"{writer:13} {alg:11} {out[-1]['form']:9} {len(data):5} bytes, opened by {', '.join(r for r, x in out[-1]['opens'].items() if x)}")
    (folder / "exchange.json").write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8", newline="\n")
    d.close()
