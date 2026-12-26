"""The two campaigns: every single change on every file, then random mixes of changes for a fixed time."""
import hashlib, json, multiprocessing, random, time
from pathlib import Path
from . import compare, dispatch, edits, files

SEED = "pqc-key-conformance 1"
PRIVATE = Path("private-reports")


def set_aside(name, base, names, answers):
    """What mustn't be published before the maintainers know: a reader that fell silent, or an error of a type that the library
    doesn't announce. It goes to private-reports/, which Git ignores, and only if that folder is there. The public results keep the
    verdict and a neutral message."""
    found = [{"reader": r, "base": base, "edits": list(names), "verdict": a["verdict"], "note": a.get("note", ""), "error": a["error"]}
             for r, a in answers.items() if a.get("note") or a["verdict"] == "no_answer"]
    if found and PRIVATE.is_dir():
        with (PRIVATE / name).open("a", encoding="utf-8", newline="\n") as f:
            f.writelines(json.dumps(x) + "\n" for x in found)


def kind_of(base):
    return files.KINDS[base.split("/")[0]]


def slim(answer):
    a = {k: answer.get(k) for k in ("verdict", "step", "alg", "fp", "pair", "rest", "error")}
    a["error"] = (a["error"] or "")[:300]
    if answer.get("rule"):
        a["rule"] = answer["rule"]
    return a


def valid_answers(d, bases):
    return {b: d.ask(kind_of(b), files.valid(b)) for b in bases}


def singles(d, only=None):
    """Yield one record for every change on every file that it fits."""
    bases = [b for b in files.every_base() if only is None or b.split("/")[1] in only]
    every = valid_answers(d, files.every_base())
    for name, e in edits.EDITS.items():
        for base in bases:
            if not e.fits(base):
                continue
            data = edits.make(base, [name])
            answers = compare.settle(d.ask(kind_of(base), data), base, [name], every)
            set_aside("singles.jsonl", base, [name], answers)
            yield {"base": base, "edit": name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                   "pattern": compare.pattern(answers), **compare.compare(answers), "answers": {r: slim(a) for r, a in answers.items()}}


# ---- Random mixes

def mix(i, only=None):
    """Case number i: always the same file and the same two to four changes."""
    rng = random.Random(f"{SEED}/{i}")
    bases = [b for b in files.every_base() if only is None or b.split("/")[1] in only]
    base = rng.choice(bases)
    fitting = [n for n, e in edits.EDITS.items() if n != "nothing" and e.fits(base)]
    return base, rng.sample(fitting, rng.choice((2, 2, 3, 3, 4)))


def lane(number, lanes, first, until, only, known, out):
    """One worker: every lanes-th case, until the time is up."""
    d = dispatch.Dispatcher()
    d.wait(30)
    every = valid_answers(d, files.every_base())
    cache = {}

    def ask(base, names):
        names = tuple(names)
        if len(names) == 1 and (base, names[0]) in known:
            return known[base, names[0]]
        if (base, names) not in cache:
            if len(cache) > 20000:
                cache.clear()
            try:
                answers = compare.settle(d.ask(kind_of(base), edits.make(base, names)), base, names, every)
                set_aside(f"random-{number}.jsonl", base, names, answers)
                cache[base, names] = compare.pattern(answers)
            except edits.NotApplicable:
                cache[base, names] = None
        return cache[base, names]

    i = first + number
    while time.time() < until:
        base, names = mix(i, only)
        full = ask(base, names)
        record = {"i": i, "base": base, "edits": names, "pattern": full}
        if full:
            verdicts = set(full.split(":")[0].upper()) & {"A", "R"}
            record["differ"] = len(verdicts) > 1 or ":" in full
            if record["differ"]:
                record["cause"] = compare.smallest_cause(names, full, lambda part: ask(base, part))
            each = [ask(base, [n]) for n in names]
            record["predicted"] = compare.predict(each) if all(each) else None
        out.put(record)
        i += lanes
    out.put(None)
    d.close()


def randoms(seconds, path, known, only=None, lanes=3, say=print):
    """Random mixes for "seconds" in total. Every line is saved at once, so a run that was cut off goes on where it stopped."""
    path = Path(path)
    spent, last = 0.0, -1
    if path.exists():
        lines = path.read_text(encoding="utf-8").splitlines()
        for line in lines:
            r = json.loads(line)
            spent, last = max(spent, r.get("t", 0)), max(last, r["i"])
        say(f"going on after case {last}, {spent:.0f} of {seconds} seconds done")
    if spent >= seconds:
        return
    first = (last // lanes + 2) * lanes if last >= 0 else 0
    began, out = time.time(), multiprocessing.Queue()
    until = began + seconds - spent
    workers = [multiprocessing.Process(target=lane, args=(n, lanes, first, until, only, known, out)) for n in range(lanes)]
    for w in workers:
        w.start()
    n, running, told = 0, lanes, time.time()
    with path.open("a", encoding="utf-8", newline="\n") as f:
        while running:
            r = out.get()
            if r is None:
                running -= 1
                continue
            r["t"] = round(spent + time.time() - began, 1)
            f.write(json.dumps(r, separators=(",", ":")) + "\n")
            f.flush()
            n += 1
            if time.time() - told > 60:
                told = time.time()
                say(f"  {n} mixes, {r['t']:.0f} of {seconds} seconds")
    for w in workers:
        w.join()
