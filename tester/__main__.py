"""The parts of the tester. run.py calls these inside the tester container; see there for the whole order."""
import gzip, json, sys, time
from pathlib import Path
from . import campaign, dispatch

RESULTS = Path("results")


def save(path, rows):
    """One JSON record on each line, so that the file can be searched and compared."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as f:
        for r in rows:
            f.write(json.dumps(r, separators=(",", ":"), ensure_ascii=False) + "\n")


def load(path):
    return [json.loads(x) for x in Path(path).read_text(encoding="utf-8").splitlines()]


def known(path):
    return {(r["base"], r["edit"]): r["pattern"] for r in load(path)}


def singles(path, only=None):
    d = dispatch.Dispatcher()
    up = d.wait(60)
    missing = set(d.links) - set(up)
    if missing:
        sys.exit(f"these readers did not start: {', '.join(sorted(missing))}")
    began = time.time()
    rows = []
    for r in campaign.singles(d, only):
        rows.append(r)
        if len(rows) % 200 == 0:
            print(f"  {len(rows)} files, {time.time() - began:.0f} s")
    save(path, rows)
    path.with_name("versions.json").write_text(json.dumps({"date": time.strftime("%Y-%m-%d"), "seconds": round(time.time() - began, 1), "readers": up}, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(f"{len(rows)} files sent to {len(up)} columns in {time.time() - began:.0f} s: {sum(r['verdicts'] or r['keys'] for r in rows)} disagreements")
    d.close()


if __name__ == "__main__":
    what, *rest = sys.argv[1:]
    if what == "singles":
        singles(RESULTS / "singles.jsonl")
    elif what == "random":
        path = RESULTS / "work" / "random.jsonl"
        path.parent.mkdir(exist_ok=True)
        campaign.randoms(float(rest[0]), path, known(RESULTS / "singles.jsonl"))
        (RESULTS / "random.jsonl.gz").write_bytes(gzip.compress(path.read_bytes(), 9, mtime=0))
        path.unlink()
    elif what == "exchange":
        from . import exchange
        exchange.run(RESULTS)
    elif what == "findings":
        from . import findings
        findings.build(RESULTS)
    elif what == "report":
        from . import report
        report.build(RESULTS)
    elif what == "quick":
        from . import findings
        work, only = RESULTS / "work" / "quick", ("ML-DSA-65", "ML-KEM-768")
        singles(work / "singles.jsonl", only)
        (work / "random.jsonl").unlink(missing_ok=True)
        campaign.randoms(60, work / "random.jsonl", known(work / "singles.jsonl"), only)
        findings.build(work)
        for f in json.loads((work / "findings.json").read_text(encoding="utf-8"))["findings"]:
            print(f"{f['id']}  {f['label']:15} {f['title']}")
        print("saved in results/work/quick")
