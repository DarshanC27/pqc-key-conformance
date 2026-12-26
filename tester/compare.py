"""Sort the answers, find disagreements, and cut each one down to its smallest cause."""
import itertools
from . import edits, files
from .dispatch import READERS

ORDER = list(READERS)
LETTER = {"accept": "A", "reject": "R", "unsupported": "u", "no_answer": "N"}


def reference(base, names):
    """The valid file that carries the same label as the changed one. None if no valid file has that label."""
    kind, alg, *form = base.split("/")
    for n in names:
        if n == "label-of-another-size" and alg:
            alg = edits.NEXT[alg]
        elif n == "label-of-other-family" and alg:
            alg = edits.OTHER[alg]
        elif n == "label-hash-ml-dsa":
            alg = None
    return "/".join([kind, alg, *form]) if alg else None


def settle(answers, base, names, valid):
    """Keep "not supported" apart from "refused". A reader that refuses even the unchanged file of this kind, size and
    form has no opinion about the change, so its refusal is recorded as "unsupported". "valid" is {base: {reader: answer}}."""
    ref = reference(base, names)
    out = {}
    for reader, a in answers.items():
        known = ref and valid[ref][reader]["verdict"] == "accept"
        if a["verdict"] == "reject" and not known:
            a = {**a, "verdict": "unsupported", "error": "(also refuses the unchanged file) " + a["error"]}
        out[reader] = a
    return out


def compare(answers):
    """Two separate questions: do the verdicts differ, and do readers that accept end up with different keys?"""
    judged = {r: a for r, a in answers.items() if a["verdict"] in ("accept", "reject")}
    keys = {a["fp"] for a in judged.values() if a["verdict"] == "accept"}
    return {"verdicts": len({a["verdict"] for a in judged.values()}) > 1, "keys": len(keys) > 1}


def disagree(answers):
    return any(compare(answers).values())


def pattern(answers):
    """One letter for each reader: A accept, a accept but the key pair doesn't work, R reject, u unsupported, N no answer.
    If two readers accept different keys, the groups follow after a colon."""
    text = "".join("a" if a["verdict"] == "accept" and a["pair"] is False else LETTER[a["verdict"]] for a in answers.values())
    keys = [a["fp"] if a["verdict"] == "accept" else None for a in answers.values()]
    different = list(dict.fromkeys(k for k in keys if k))
    return text + (":" + "".join(str(different.index(k) + 1) if k else "-" for k in keys) if len(different) > 1 else "")


def predict(singles):
    """What a mix of changes should give if each change acts alone: refused if any one of them is refused."""
    out = ""
    for letters in zip(*(s.split(":")[0] for s in singles)):
        out += next((x for x in "NuRa" if x in letters), "A")
    return out


def smallest_cause(names, full, ask):
    """The smallest set of changes that still gives the same answers as all of them together, in the original order.
    ask(names) returns the pattern for those changes, or None if they can't be applied. Sets are tried from small to large,
    so nothing smaller is overlooked."""
    for size in range(1, len(names)):
        for part in itertools.combinations(names, size):
            if ask(part) == full:
                return list(part)
    return list(names)


def smallest_file(bases, names):
    """Of several files that show the same thing, the one with the fewest bytes."""
    return min(bases, key=lambda b: (len(edits.make(b, names)), b))
