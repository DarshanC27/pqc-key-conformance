"""Put every disagreement under its finding, keep the smallest file for each, and write scripts that try them without the tester."""
import collections, functools, gzip, itertools, json
from pathlib import Path
import yaml
from . import compare, dispatch, edits, files

RULES = Path("rules")
LETTERS = list(dispatch.READERS)


def lines(path):
    path = Path(path)
    if path.exists():
        text = path.read_text(encoding="utf-8")
    else:
        text = gzip.decompress(path.with_name(path.name + ".gz").read_bytes()).decode()
    return [json.loads(x) for x in text.splitlines()]


def table(name):
    return yaml.safe_load((RULES / name).read_text(encoding="utf-8"))


def judged(pattern):
    return sum(x in "AaR" for x in pattern.split(":")[0])


def cases(singles):
    """{(edit, kind): the disagreeing record that most readers can judge, and of those the one with the fewest bytes}"""
    groups = collections.defaultdict(list)
    for r in singles:
        if r["verdicts"] or r["keys"]:
            groups[r["edit"], r["base"].split("/")[0]].append(r)
    return groups, {k: min(v, key=lambda r: (-judged(r["pattern"]), r["bytes"], r["base"])) for k, v in groups.items()}


def commands(name, kind, alg):
    """How to try one file with nothing but the library's own command, or a program of a few lines that calls its public functions."""
    f = f"{name}.der"
    family, signs = alg[:6], alg.startswith("ML-DSA")
    if kind == "cert":
        openssl = f"openssl x509 -inform DER -in {f} -noout -pubkey"
        if signs:
            openssl = f"openssl x509 -inform DER -in {f} -out /tmp/c.pem && openssl verify -no_check_time -check_ss_sig -CAfile /tmp/c.pem /tmp/c.pem"
    else:
        openssl = f"openssl pkey {'-pubin ' if kind == 'public' else ''}-inform DER -in {f} -noout"
    out = {"openssl": openssl}
    if kind == "private":
        low = family.lower()
        out["openssl-prefer"] = f"{openssl} -provparam {low}.prefer_seed=no"
        out["openssl-retain"] = f"{openssl} -provparam {low}.retain_seed=no"
    return {**out, "bouncycastle": f"java Repro {kind} {family} < {f}", "go": f"repro {kind} < {f}",
            "rustcrypto": f"repro {kind} {alg} < {f}", "pyca": f"python /app/repro.py {kind} < {f}"}


def scripts(folder, chosen):
    """One shell script for each library. It prints "accepted" or "refused" and the first words of the message for every case."""
    out = collections.defaultdict(list)
    for (edit, kind), r in chosen.items():
        alg = compare.reference(r["base"], [edit]).split("/")[1]
        for reader, command in commands(f"{edit}.{kind}", kind, alg).items():
            image = reader.split("-")[0]
            out[image].append(f"try {reader} {edit}.{kind} '{command}'")
    (folder / "reproduce").mkdir(parents=True, exist_ok=True)
    for image, rows in out.items():
        (folder / "reproduce" / f"{image}.sh").write_text("\n".join([
            "# Made by tester/findings.py. run.py starts it inside the library's own image, with results/ mounted at /r.",
            "cd /r/cases",
            'try() {',
            '  if sh -c "$3" > /tmp/said 2>&1; then verdict=accepted; else verdict=refused; fi',
            '''  echo "$1 $2 $verdict $(tr -c '[:print:]' ' ' < /tmp/said | cut -c 1-160)"''',
            "}", *rows]) + "\n", encoding="utf-8", newline="\n")


def reproduced(folder, chosen):
    """Compare what the libraries' own tools said with what the readers said."""
    out = []
    for path in sorted((folder / "reproduce").glob("*.txt")):
        for line in path.read_text(encoding="utf-8").splitlines():
            reader, name, verdict, *said = line.split(" ", 3)
            edit, kind = name.rsplit(".", 1)
            if (edit, kind) not in chosen:
                continue
            letter = chosen[edit, kind]["pattern"][LETTERS.index(reader)]
            out.append({"reader": reader, "case": name, "tool": verdict, "reader_said": letter, "same": (verdict == "accepted") == (letter in "Aa"), "said": (said or [""])[0].strip()})
    return out


@functools.lru_cache(maxsize=4000)
def made(base, names):
    try:
        return edits.make(base, list(names) or ["nothing"])
    except edits.NotApplicable:
        return None


def replaced(base, names):
    """True if the file is byte for byte the one that a part of the changes makes: one change undid or overwrote another."""
    whole = edits.make(base, names)
    return any(made(base, part) == whole for size in range(len(names)) for part in itertools.combinations(names, size))


def mixes(rows, where):
    """What the random mixes add: which finding explains each one, and where changes together do something that they don't do alone."""
    made = [r for r in rows if r["pattern"]]
    explained, count, together = collections.Counter(), collections.Counter(), collections.defaultdict(list)
    for r in made:
        kind = r["base"].split("/")[0]
        if r["differ"]:
            count["disagreements"] += 1
            count["one" if len(r["cause"]) == 1 else "several"] += 1
            if len(r["cause"]) == 1:
                explained[where.get((r["cause"][0], kind), "?")] += 1
        now = r["pattern"].split(":")[0]
        if all(a == b or "u" in (a, b) for a, b in zip(r["predicted"] or now, now)):
            count["as_predicted"] += 1
        elif replaced(r["base"], r["edits"]):
            count["undone"] += 1
        else:
            count["interplay"] += 1
            together[kind, " + ".join(sorted(r.get("cause") or r["edits"]))].append(r)
    return {"mixes": len(rows), "applicable": len(made), "minutes": round(max((r["t"] for r in rows), default=0) / 60), "silent": sum("N" in r["pattern"] for r in made),
            "different_keys": sum(":" in r["pattern"] for r in made), **{x: count[x] for x in ("disagreements", "one", "several", "as_predicted", "undone", "interplay")},
            "explained": dict(explained.most_common()),
            "together": [{"kind": key[0], "changes": key[1], "times": len(v), "base": v[0]["base"], "pattern": v[0]["pattern"], "predicted": v[0]["predicted"]}
                         for key, v in sorted(together.items(), key=lambda x: -len(x[1]))[:25]]}


def build(folder):
    folder = Path(folder)
    singles, table_of = lines(folder / "singles.jsonl"), table("findings.yaml")
    where = {(e, k): f["id"] for f in table_of for e in f["edits"] for k in f["kinds"]}
    groups, chosen = cases(singles)
    unsorted = [k for k in chosen if k not in where]
    (folder / "cases").mkdir(parents=True, exist_ok=True)
    for old in (folder / "cases").glob("*.der"):
        old.unlink()
    for (edit, kind), r in chosen.items():
        (folder / "cases" / f"{edit}.{kind}.der").write_bytes(edits.make(r["base"], [edit]))
    scripts(folder, chosen)
    out = []
    for f in table_of:
        mine = [k for k in chosen if where.get(k) == f["id"]]
        if not mine:
            continue
        first = min(mine, key=lambda k: (f["edits"].index(k[0]), f["kinds"].index(k[1])))
        out.append({**{k: f[k] for k in ("id", "title", "label", "rules", "why", "means")}, "first": ".".join(first), "cases": [
            {"name": f"{e}.{k}", "edit": e, "kind": k, "base": chosen[e, k]["base"], "bytes": chosen[e, k]["bytes"], "pattern": chosen[e, k]["pattern"],
             "files": len(groups[e, k]), "patterns": dict(collections.Counter(r["pattern"] for r in groups[e, k]))} for e, k in mine]})
    source, target = max(folder.glob("random.jsonl*"), default=None, key=lambda p: p.stat().st_mtime), folder / "random.json"
    if source and not (target.exists() and target.stat().st_mtime > source.stat().st_mtime):      # this part takes minutes, so do it once for each run
        target.write_text(json.dumps(mixes(lines(folder / "random.jsonl"), where), indent=1) + "\n", encoding="utf-8", newline="\n")
    held = sorted(Path("private-reports").glob("P*.md"))
    if held or not (folder / "held_back.json").exists():
        (folder / "held_back.json").write_text(json.dumps({"count": len(held)}) + "\n", encoding="utf-8", newline="\n")
    result = {"singles": len(singles), "disagreeing": sum(r["verdicts"] or r["keys"] for r in singles), "different_keys": sum(r["keys"] for r in singles),
              "silent": sum("N" in r["pattern"].split(":")[0] for r in singles), "findings": out, "unsorted": [".".join(k) for k in unsorted]}
    (folder / "findings.json").write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(f"{len(out)} findings from {result['disagreeing']} disagreements; not sorted yet: {', '.join(result['unsorted']) or 'none'}")
    return result
