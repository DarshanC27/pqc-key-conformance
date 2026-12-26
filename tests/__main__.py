"""Run by run.py inside the tester container: python -m tests main | stopped | frozen.

"stopped" and "frozen" run while run.py has stopped or paused the Go reader. Each test prints one line."""
import collections, hashlib, json, re, sys, tempfile, time, traceback
from pathlib import Path
from tester import campaign, compare, der, dispatch, edits, files, findings
from . import fakes

TESTS = []
RESULTS = Path("results")


class Skip(Exception):
    pass


def test(*modes):
    def keep(f):
        TESTS.append((f, modes or ("main",)))
        return f
    return keep


def saved():
    if not (RESULTS / "singles.jsonl").exists():
        raise Skip("no saved run")
    return findings.lines(RESULTS / "singles.jsonl")


class live:
    """One dispatcher for all tests, and what every reader says about the valid files."""
    d = None

    @classmethod
    def up(cls):
        if cls.d is None:
            cls.d = dispatch.Dispatcher()
            missing = set(cls.d.links) - set(cls.d.wait(60))
            assert not missing, f"not running: {missing}"
            cls.valid = campaign.valid_answers(cls.d, files.every_base())
        return cls.d

    @classmethod
    def ask(cls, base, names):
        d = cls.up()
        return compare.settle(d.ask(campaign.kind_of(base), edits.make(base, names)), base, names, cls.valid)


# ---- Step 1: the valid files

RFC = {  # first 16 digits of the SHA-256 of the example files printed in RFC 9881 and RFC 9935, Appendix C
    "private/ML-DSA-44/seed": "c823cb6a31172daa", "private/ML-DSA-44/expanded": "35cb529103b3a9ed", "private/ML-DSA-44/both": "e355e29f28e537fc",
    "private/ML-DSA-65/seed": "af965903772933b6", "private/ML-DSA-65/expanded": "fae10810e47ed4b4", "private/ML-DSA-65/both": "5259463f8ec68e21",
    "private/ML-DSA-87/seed": "72cc4260a8d3d762", "private/ML-DSA-87/expanded": "8e2e40f141d1d678", "private/ML-DSA-87/both": "c71913419ea426e9",
    "public/ML-DSA-44": "837832708c5236d9", "public/ML-DSA-65": "b8b62131bfbe8443", "public/ML-DSA-87": "07e57c4f14dbad12",
    "private/ML-KEM-512/seed": "0fc934e3fb800359", "private/ML-KEM-512/expanded": "38be7feecbbe6e6e", "private/ML-KEM-512/both": "8426d7497a2ff1a4",
    "private/ML-KEM-768/seed": "67d4dc57d8f9e288", "private/ML-KEM-768/expanded": "994f7473b34fad03", "private/ML-KEM-768/both": "95738d2a0b7252a1",
    "private/ML-KEM-1024/seed": "2c19d9d89d8c36ff", "private/ML-KEM-1024/expanded": "9cded660a340a6e7", "private/ML-KEM-1024/both": "91004b1817d798dd",
    "public/ML-KEM-512": "0e3c8b89b54202d2", "public/ML-KEM-768": "c23e23dd3d485a92", "public/ML-KEM-1024": "d2b7480ae006a14b"}


@test()
def valid_files_equal_the_examples_in_the_rfcs():
    for base, start in RFC.items():
        assert hashlib.sha256(files.valid(base)).hexdigest().startswith(start), base


@test()
def valid_file_has_the_same_fingerprint_in_every_library_that_accepts_it():
    live.up()
    for base, answers in live.valid.items():
        accepted = {r: a["fp"] for r, a in answers.items() if a["verdict"] == "accept"}
        assert len(accepted) >= 4 and len(set(accepted.values())) == 1, (base, accepted)
        assert all(a["pair"] is not False for a in answers.values() if a["verdict"] == "accept"), base
        settled = compare.settle(answers, base, [], live.valid)
        assert not compare.disagree(settled), base


# ---- Step 2: the DER editor

@test()
def change_that_changes_nothing_gives_identical_bytes():
    for base in files.every_base():
        assert edits.make(base, ["nothing"]) == files.valid(base), base


@test()
def every_other_change_changes_the_file():
    for name, e in edits.EDITS.items():
        for base in files.every_base():
            if name != "nothing" and e.fits(base):
                assert edits.make(base, [name]) != files.valid(base), (name, base)


@test()
def lengths_are_right_at_every_boundary():
    for n, head in ((0, "0400"), (127, "047f"), (128, "048180"), (255, "0481ff"), (256, "04820100"), (65535, "0482ffff"), (65536, "0483010000")):
        data = der.octets(bytes(n)).encode()
        assert data == bytes.fromhex(head) + bytes(n), n
        assert der.parse(data)[0].encode() == data, n


@test()
def outer_lengths_are_repaired_after_a_change():
    """Make a value longer deep inside, and read the file with a separate few lines that only follow the lengths."""
    def walk(data):
        tag, first = data[0], data[1]
        octets = first & 127 if first & 128 else 0
        size = int.from_bytes(data[2:2 + octets], "big") if octets else first
        assert len(data) >= 2 + octets + size
        return tag, data[2 + octets:2 + octets + size], data[2 + octets + size:]
    for base in files.every_base():
        name = "seed-one-long" if "/seed" in base and "+" not in base or base.endswith("/both") else "expanded-one-long" if base.endswith("/expanded") else "parameters-string"
        tag, body, rest = walk(edits.make(base, [name]))
        assert tag == 0x30 and not rest, base
        while body:
            _, _, body = walk(body)


@test()
def planted_fault_unrepaired_length_is_noticed():
    data = bytearray(files.valid("public/ML-DSA-44"))
    data[3] += 1
    assert live.up().ask(files.KINDS["public"], bytes(data))["strict"]["verdict"] == "reject"
    assert edits.make("public/ML-DSA-44", ["nothing"]) != bytes(data)


@test()
def same_change_gives_the_same_bytes_as_in_the_saved_run():
    for r in saved():
        assert hashlib.sha256(edits.make(r["base"], [r["edit"]])).hexdigest() == r["sha256"], (r["base"], r["edit"])


@test()
def three_bad_files_equal_the_bad_examples_in_the_rfcs():
    """RFC 9881 C.4 and RFC 9935 C.4 print private keys that are wrong on purpose. Three of our changes make the same files."""
    for base, name, start in (("private/ML-DSA-44/expanded", "public-key-hash-differs", "9f258d3fed62e43a"), ("private/ML-KEM-512/expanded", "secret-differs", "0a37bb485c9cd028"),
                              ("private/ML-KEM-512/expanded", "public-key-hash-differs", "d46441fb4354c3e4")):
        assert hashlib.sha256(edits.make(base, [name])).hexdigest().startswith(start), (base, name)


# ---- Step 3: the dispatcher

@test()
def every_reader_gets_identical_bytes():
    seen = []
    readers = {f"r{i}": (fakes.Fake(lambda k, d: seen.append((k, d)) or fakes.says("accept", "a")).address, 0) for i in range(3)}
    data = files.valid("cert/ML-DSA-87")
    dispatch.Dispatcher(readers).ask(3, data)
    assert seen == [(3, data)] * 3


@test("stopped")
def stopped_reader_is_no_answer_and_never_reject():
    d = dispatch.Dispatcher()
    for base in ("private/ML-DSA-44/seed", "public/ML-DSA-65", "cert/ML-DSA-87"):
        for names in ([], ["parameters-null"]):
            answers = d.ask(campaign.kind_of(base), edits.make(base, names))
            assert answers["go"]["verdict"] == "no_answer", answers["go"]
            assert answers["strict"]["verdict"] == ("reject" if names else "accept")
            assert not names or compare.pattern(answers)[dispatch.READERS_ORDER.index("go")] == "N"


@test("frozen")
def frozen_reader_is_no_answer_after_the_time_limit():
    d, began = dispatch.Dispatcher(limit=2.0), time.monotonic()
    answers = d.ask(2, files.valid("public/ML-DSA-44"))
    assert answers["go"]["verdict"] == "no_answer" and answers["strict"]["verdict"] == "accept", answers["go"]
    assert 1 < time.monotonic() - began < 6


@test()
def reader_that_hangs_breaks_off_or_talks_nonsense_is_no_answer():
    readers = {"asleep": (fakes.Fake(fakes.falls_asleep).address, 0), "cut": (fakes.Fake(fakes.cuts_off).address, 0), "nonsense": (fakes.Fake(fakes.talks_nonsense).address, 0),
               "gone": ("127.0.0.1:9", 0), "fine": (fakes.Fake(fakes.careless).address, 0)}
    answers = dispatch.Dispatcher(readers, limit=0.5).ask(1, b"anything")
    assert {r: a["verdict"] for r, a in answers.items()} == {"asleep": "no_answer", "cut": "no_answer", "nonsense": "no_answer", "gone": "no_answer", "fine": "accept"}, answers


# ---- Step 4: the answers

@test()
def not_supported_is_never_counted_as_a_refusal():
    d = live.up()
    raw = d.ask(files.KINDS["private"], files.valid("private/ML-KEM-512/both"))
    assert raw["go"]["verdict"] != "accept" and raw["pyca"]["verdict"] != "accept"
    answers = live.ask("private/ML-KEM-512/both", ["nothing"])
    assert compare.pattern(answers) == "AAAAuuuA", compare.pattern(answers)
    assert compare.compare(answers) == {"verdicts": False, "keys": False}
    wrong = {r: {**a, "verdict": "reject"} if a["verdict"] == "unsupported" else a for r, a in answers.items()}
    assert compare.disagree(wrong), "if it were counted as a refusal, a valid file would look like a disagreement"


@test()
def strict_reader_names_the_broken_rule():
    expected = {"seed-of-another-key": "seed-mismatch", "parameters-null": "parameters-", "one-unused-bit": "raw-public-key", "public-key-hash-differs": ("hash-check", "derived-from-seed"),
                "seed-tag-explicit": "choice", "byte-after-the-end": "nothing-after", "version-unknown": "version", "labels-differ": "same-label", "s1-out-of-range": "range-of-s",
                "public-value-too-large": "modulus-check", "key-usage-empty": "usage-one-bit", "signature-changed": "signature-valid", "public-field-of-another-key": "public-field"}
    left = set(expected)
    for name, e in edits.EDITS.items():
        for base in files.every_base():
            if name in expected and e.fits(base):
                rule = live.ask(base, [name])["strict"].get("rule", "")
                assert rule.startswith(expected[name]), (name, base, rule)
                left.discard(name)
    assert not left, left


@test()
def known_starting_point_mismatched_halves_in_openssl():
    """Known before this project: OpenSSL compares the two halves, and with prefer_seed=no it doesn't. Checked again with this version."""
    for alg in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
        answers = live.ask(f"private/{alg}/both", ["seed-of-another-key"])
        assert answers["openssl"]["verdict"] == "reject" and "does not match seed" in answers["openssl"]["error"], answers["openssl"]
        assert answers["openssl-prefer"]["verdict"] == "accept"
        assert answers["openssl-prefer"]["fp"] == live.valid[f"private/{alg}/both"]["openssl"]["fp"], "it must be the key of the expanded half"


# ---- Step 5: the comparator

@test()
def careless_reader_is_flagged_on_every_bad_file():
    """A planted reader that says yes to everything, beside the strict reader."""
    d = dispatch.Dispatcher({"strict": dispatch.READERS["strict"], "careless": (fakes.Fake(fakes.careless).address, 0)})
    bad = 0
    for name, e in edits.EDITS.items():
        for base in files.every_base():
            if not e.fits(base) or not any(base.split("/")[1] == a for a in ("ML-DSA-44", "ML-KEM-512")):
                continue
            answers = d.ask(campaign.kind_of(base), edits.make(base, [name]))
            if answers["strict"]["verdict"] == "reject":
                bad += 1
                assert compare.compare(answers)["verdicts"], (name, base)
    assert bad > 150, bad


@test()
def reader_with_a_wrong_key_is_flagged_although_the_verdicts_agree():
    wrong = fakes.Fake(lambda k, d: fakes.says("accept", "0" * 64))
    d = dispatch.Dispatcher({"strict": dispatch.READERS["strict"], "wrong": (wrong.address, 0)})
    for base in files.every_base():
        assert compare.compare(d.ask(campaign.kind_of(base), files.valid(base))) == {"verdicts": False, "keys": True}, base


@test()
def no_answer_is_shown_but_is_no_opinion():
    answers = {"a": fakes.says("accept", "1"), "b": dispatch.silence("test"), "c": fakes.says("unsupported")}
    assert not compare.disagree(answers) and compare.pattern(answers) == "ANu"
    answers["d"] = fakes.says("reject")
    assert compare.disagree(answers) and compare.pattern(answers) == "ANuR"


# ---- Step 6: the minimiser

@test()
def minimiser_finds_the_planted_cause():
    names = ["a", "b", "c", "d"]
    for cause in (["c"], ["b", "d"], ["a", "c", "d"], names):
        asked = []
        found = compare.smallest_cause(names, "AR", lambda part: asked.append(part) or ("AR" if set(cause) <= set(part) else "AA"))
        assert found == cause, (found, cause)
        assert all(len(p) <= len(cause) for p in asked)


@test()
def minimiser_cuts_a_real_mix_to_one_change():
    base, names = "private/ML-DSA-65/seed", ["attribute-present", "seed-as-plain-string"]
    full = compare.pattern(live.ask(base, names))
    assert compare.smallest_cause(names, full, lambda part: compare.pattern(live.ask(base, list(part)))) == ["seed-as-plain-string"]


@test()
def random_mixes_repeat_and_a_cut_off_run_goes_on():
    assert [campaign.mix(i) for i in range(50)] == [campaign.mix(i) for i in range(50)]
    live.up()
    known = {}
    with tempfile.TemporaryDirectory() as t:
        path = Path(t) / "random.jsonl"
        campaign.randoms(2, path, known, ("ML-KEM-512",), say=lambda x: None)
        first = path.read_text().splitlines()
        campaign.randoms(4, path, known, ("ML-KEM-512",), say=lambda x: None)
        both = path.read_text().splitlines()
    numbers = [json.loads(x)["i"] for x in both]
    assert first and both[:len(first)] == first and len(both) > len(first) and len(set(numbers)) == len(numbers), (len(first), len(both))


# ---- Step 7: the findings and the rules

@test()
def every_saved_disagreement_has_a_finding_and_every_finding_a_rule():
    rules, table = {r["id"]: r for r in findings.table("rules.yaml")}, findings.table("findings.yaml")
    where = collections.Counter((e, k) for f in table for e in f["edits"] for k in f["kinds"])
    seen = {(r["edit"], r["base"].split("/")[0]) for r in saved() if r["verdicts"] or r["keys"]}
    assert set(where) >= seen, sorted(seen - set(where))
    assert max(where.values()) == 1
    for f in table:
        assert f["label"] in ("bug", "allowed choice", "unclear rule") and f["rules"], f["id"]
        levels = {rules[r]["level"] for r in f["rules"]}
        assert f["label"] != "bug" or "none" not in levels, f"{f['id']} is called a bug without a sentence to quote"
        assert f["label"] != "allowed choice" or levels & {"SHOULD", "MAY", "text"}, f["id"]
    used = {a["rule"] for r in saved() for a in r["answers"].values() if a.get("rule")}
    assert used <= set(rules), used - set(rules)


@test()
def saved_run_repeats_on_the_small_sizes():
    """Send a third of the files again. Every reader must say what it said in the saved run."""
    wrong = []
    for r in saved():
        if r["base"].split("/")[1] in ("ML-DSA-44", "ML-KEM-512") and compare.pattern(live.ask(r["base"], [r["edit"]])) != r["pattern"]:
            wrong.append((r["base"], r["edit"]))
    assert not wrong, wrong[:5]


@test()
def own_tools_of_the_libraries_say_the_same_as_the_readers():
    if not (RESULTS / "reproduce" / "openssl.txt").exists():
        raise Skip("no saved reproduction")
    _, chosen = findings.cases(saved())
    rows = findings.reproduced(RESULTS, chosen)
    notes = findings.table("differences.yaml")
    assert len(rows) > 300, len(rows)
    unexplained = [(r["reader"], r["case"]) for r in rows if not r["same"] and [r["reader"], r["case"]] not in [n["where"] for n in notes]]
    assert not unexplained, unexplained


@test()
def faults_planted_in_our_own_code_are_noticed():
    """Break one function at a time. The test beside it must fail, or it isn't worth much."""
    length, silence = der.length, dispatch.silence
    faults = [(compare, "settle", lambda answers, *rest: answers, not_supported_is_never_counted_as_a_refusal),
              (compare, "compare", lambda answers: {"verdicts": False, "keys": False}, careless_reader_is_flagged_on_every_bad_file),
              (compare, "smallest_cause", lambda names, full, ask: list(names), minimiser_finds_the_planted_cause),
              (der, "length", lambda n, octets=None: length(n - 1 if n > 300 else n, octets), change_that_changes_nothing_gives_identical_bytes),
              (dispatch, "silence", lambda why: {**silence(why), "verdict": "reject"}, reader_that_hangs_breaks_off_or_talks_nonsense_is_no_answer)]
    for module, name, broken, watch in faults:
        good = getattr(module, name)
        setattr(module, name, broken)
        try:
            watch()
        except AssertionError:
            continue
        finally:
            setattr(module, name, good)
        raise AssertionError(f"nobody noticed the broken {module.__name__}.{name}")


@test()
def numbers_in_the_texts_are_those_of_the_saved_run():
    if not Path("REPORT.md").exists():
        raise Skip("no report yet")
    found, mixes = (json.loads((RESULTS / x).read_text(encoding="utf-8")) for x in ("findings.json", "random.json"))
    labels = collections.Counter(f["label"] for f in found["findings"])
    needed = [f"On {found['disagreeing']} of {found['singles']} files", f"{len(found['findings'])} findings", f"{mixes['applicable']:,}", f"{mixes['minutes']} minutes"]
    for name in ("README.md", "REPORT.md"):
        text = Path(name).read_text(encoding="utf-8")
        assert not [x for x in needed if x not in text], (name, [x for x in needed if x not in text])
    readme, report, page = (Path(x).read_text(encoding="utf-8") for x in ("README.md", "REPORT.md", "results.html"))
    assert f"{labels['bug']} bug, {labels['allowed choice']} choices" in readme and f"| Bug | {labels['bug']} |" in report
    for f in found["findings"]:
        assert f'id="{f["id"]}"' in page and Path(f"docs/findings/{f['id']}.md").exists() and f["title"] in report, f["id"]


@test()
def pages_need_nothing_from_outside():
    for name in ("results.html", "story.html"):
        if not Path(name).exists():
            raise Skip("no pages yet")
        text = Path(name).read_text(encoding="utf-8")
        assert not re.search(r"""(?:src|srcset)=["']?(?:https?:)?//|<link[^>]+href|@import|url\(\s*["']?http""", text), name


def main(mode):
    for f, modes in TESTS:
        if mode not in modes:
            continue
        name, began = f.__name__.replace("_", " "), time.time()
        try:
            f()
            print(f"ok {name} ({time.time() - began:.1f} s)", flush=True)
        except Skip as e:
            print(f"skipped {name}: {e}", flush=True)
        except Exception as e:
            last = traceback.extract_tb(e.__traceback__)[-1]
            print(f"FAILED {name}: {type(e).__name__} {str(e)[:300]} (line {last.lineno})", flush=True)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "main")
