"""Make results.html, the page of each finding and project.json from saved results only."""
import collections, json, sys
from pathlib import Path
sys.path.insert(0, "tools")
import pagekit as k
from . import dispatch, edits, files, findings, pictures

SLUG = "pqc-key-conformance"
CODE = f"https://github.com/DarshanC27/{SLUG}"
SITE = "https://darshanc27.github.io/post-quantum-lab/"
TITLE = "Conformance tester for post-quantum keys and certificates"
STATE = {"A": ("good", "Accepts"), "a": ("warn", "Accepts, pair fails"), "x": ("warn", "Accepts another key"), "R": ("bad", "Rejects"), "u": ("unknown", "Not supported"), "N": ("none", "No answer")}
LEGEND = [("good", "Accepts"), ("warn", "Accepts, but the key is wrong or doesn't work"), ("bad", "Rejects"), ("unknown", "Not supported"), ("none", "No answer")]
KIND = {"private": "private key", "public": "public key", "cert": "certificate"}
FORM = {"seed": "seed", "expanded": "expanded key", "both": "seed and expanded key", "seed+public": "seed with public key field"}
VALID = set()      # the fingerprints of the valid keys
LABEL = {"bug": "Bug", "allowed choice": "Allowed choice", "unclear rule": "Unclear rule"}
READERS = list(dispatch.READERS)
SHOWN = [i for i, r in enumerate(READERS) if r != "openssl-retain"]     # it never differed from the default settings, see build()
COLUMNS = [dispatch.READERS[READERS[i]][3] for i in SHOWN]
SCRIPT = """<script>(()=>{const go=()=>{const d=document.getElementById(location.hash.slice(1));if(d&&d.tagName==="DETAILS"){d.open=true;d.scrollIntoView()}};
addEventListener("hashchange",go);go()})()</script>"""
STYLE = """<style>details.finding{border-top:1px solid var(--line);padding:14px 0;margin:0} details.finding:first-of-type{border-top:0}
details.finding>summary{font-size:17px;color:var(--ink)} details.finding h4{margin:20px 0 6px;font-size:15px} details.finding blockquote{margin:10px 0;padding:2px 14px;border-left:3px solid var(--axis)}
details.finding cite{font-style:normal;color:var(--ink2);font-size:14px} .grid th[scope=row]{min-width:240px}
.finding table:not(.grid) th:nth-child(2),.finding table:not(.grid) td:nth-child(2){text-align:left} td code{white-space:nowrap;font-size:12px}</style>"""


def merge(records):
    """Files that all readers treat alike share one row. "Not supported" goes with anything, and the tooltip gives the counts."""
    out = []
    for r in records:
        p = r["pattern"].split(":")[0]
        for g in out:
            if all(a == b or "u" in (a, b) for a, b in zip(g["letters"], p)):
                g["letters"] = "".join(b if a == "u" else a for a, b in zip(g["letters"], p))
                g["records"].append(r)
                break
        else:
            out.append({"letters": p, "records": [r]})
    return out


def scope(records):
    """In words: which files a row stands for."""
    parts = [r["base"].split("/") for r in records]
    kind, algs = parts[0][0], sorted({p[1] for p in parts}, key=list(files.SIZES).index)
    families = {a[:6] for a in algs}
    text = KIND[kind]
    if len(families) == 1:
        family = families.pop()
        text += f", {family}" if len(algs) == 3 else ", " + ", ".join(algs)
    forms = [p[2] for p in parts if len(p) > 2]
    if forms and set(forms) != set(files.FORMS):
        text += " (" + ", ".join(FORM[f] for f in files.FORMS if f in forms) + ")"
    return text


def letters(group):
    """The group's letters, with x for a reader that accepts and ends up with a key that no valid file holds."""
    keys = [{r["answers"][READERS[i]]["fp"] for r in group["records"] if r["pattern"][i] == "A"} for i in range(len(READERS))]
    return "".join("x" if letter == "A" and not k & VALID else letter for letter, k in zip(group["letters"], keys))


def cells(group):
    out = []
    now = letters(group)
    for i in SHOWN:
        letter, first = now[i], group["letters"][i]
        count = collections.Counter(r["pattern"][i] for r in group["records"])
        words = next((r["answers"][READERS[i]]["error"] for r in group["records"] if r["pattern"][i] == first and r["answers"][READERS[i]]["error"]), "")
        tip = ", ".join(f"{STATE[x][1]}: {n}" for x, n in count.most_common()) if len(count) > 1 else words[:140]
        out.append((*STATE[letter], tip))
    return out


def quote(rule):
    source = f"{rule['source']}, section {rule['section']}" if rule["section"] != "all" else rule["source"]
    source = source.replace("section A", "Appendix A").replace("section C.4", "Appendix C.4")
    if rule["level"] == "none":
        return rule["quote"], f"Searched: {source}"
    return f"“{rule['quote']}”", source + (". The sentence is about the file." if rule["binds"] == "file" else ". The sentence is about the reader.")


def tools(case, said):
    """What each library's own tool says about this file, with the command."""
    alg = findings.compare.reference(case["base"], [case["edit"]]).split("/")[1]
    commands = findings.commands(case["name"], case["kind"], alg)
    return [(dispatch.READERS[r][3], commands[r], said.get((r, case["name"]))) for r in commands]


def markdown(f, rules, rows, said):
    lines = [f"# {f['id']}: {f['title']}", "", f"**{LABEL[f['label']]}.** {f['why']}", "", f"**What it means.** {f['means']}", "", "## The sentences that decide it", ""]
    for r in f["rules"]:
        text, source = quote(rules[r])
        lines += [f"> {text}", ">", f"> {source}", ""]
    lines += ["## What the libraries say", "", "| Change | File | " + " | ".join(COLUMNS) + " |", "|---|---|" + "---|" * len(COLUMNS)]
    lines += [f"| {t} | {s} | " + " | ".join(STATE[letters(g)[i]][1] for i in SHOWN) + " |" for t, s, g in rows]
    lines += ["", "\"Not supported\" means that the library also refuses the unchanged file of this kind.", "", "## Try it with the library's own tool", "",
              "The files are in [results/cases](../../results/cases). Open a shell in a library's image (`openssl`, `bouncycastle`, `go`, `rustcrypto` or `pyca`):", "",
              "```", "docker run --rm -it -v ./results/cases:/c -w /c pqclab-p02-go:1 sh", "```", ""]
    for c in f["cases"]:
        lines += [f"`{c['name']}.der`: {edits.EDITS[c['edit']].text.lower()[0].upper() + edits.EDITS[c['edit']].text[1:]}. {c['bytes']:,} bytes, made from the valid file `{c['base']}`.", "",
                  "| Library | Command | It says |", "|---|---|---|"]
        lines += [f"| {name} | `{command}` | {(verdict or {}).get('tool', 'not run')} |" for name, command, verdict in tools(c, said)]
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def project(found, mixes, held, tests):
    labels = collections.Counter(f["label"] for f in found["findings"])
    total = len(found["findings"])
    first = tests.splitlines()[0].replace(",", "").split()
    date = json.loads(Path("results/versions.json").read_text(encoding="utf-8"))["date"]
    return {"id": "P02", "slug": SLUG, "title": TITLE, "tagline": "Identical post-quantum key files, five crypto libraries, one strict reader, and where they disagree",
            "question": "Where do crypto libraries disagree about the same key file, and is each disagreement a bug, an allowed choice, or an unclear rule in the standard?",
            "answer": f"On {found['disagreeing']} of {found['singles']} files, most of them slightly changed, the readers disagree. Of the {total} causes, {labels['bug']} is a bug, {labels['allowed choice']} are choices that the standards allow, "
                      f"and in {labels['unclear rule']} the standard says how a file must look but not what a reader must do. A new private key from OpenSSL or Bouncy Castle can't be opened by Go, RustCrypto or Python cryptography.",
            "headline": [{"value": f"{found['disagreeing']} of {found['singles']}", "label": "files on which the readers disagree"},
                         {"value": f"{labels['bug']} / {labels['allowed choice']} / {labels['unclear rule']}", "label": "bug / allowed choice / unclear rule"},
                         {"value": f"{mixes['applicable']:,}", "label": f"random mixes in {mixes['minutes']} minutes, without a crash"}],
            "steps": ["Valid keys and certificates are the starting files", "The DER editor makes one named change", "The dispatcher sends the same bytes to six readers", "Each reader returns a verdict and a fingerprint",
                      "The comparator flags answers that differ", "The minimiser finds the smallest cause", "Each finding is compared with the text of the standard"],
            "stack": ["Python", "Docker", "C with OpenSSL", "Java with Bouncy Castle", "Go", "Rust with RustCrypto", "Python cryptography"],
            "algorithms": ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"],
            "standards": ["RFC 9881", "RFC 9935", "RFC 5958", "RFC 5280", "RFC 7468", "FIPS 203", "FIPS 204"],
            "limits": ["One version of each library was tested, mostly with default settings", "The labels are our reading of the standards, with the deciding sentences quoted",
                       f"The random run took {mixes['minutes']} minutes instead of one hour", f"{held} findings are held back until the maintainers have been told"][:4 if held else 3],
            "tests": {"passed": int(first[0]), "failed": int(first[2]), "skipped": int(first[4]), "command": "python run.py tests", "date": date}}


def build(folder):
    folder = Path(folder)
    singles, found = findings.lines(folder / "singles.jsonl"), json.loads((folder / "findings.json").read_text(encoding="utf-8"))
    versions = json.loads((folder / "versions.json").read_text(encoding="utf-8"))
    mixes = json.loads((folder / "random.json").read_text(encoding="utf-8"))
    exchange = json.loads((folder / "exchange.json").read_text(encoding="utf-8"))
    held = json.loads((folder / "held_back.json").read_text(encoding="utf-8"))["count"]
    rules = {r["id"]: r for r in findings.table("rules.yaml")}
    _, chosen = findings.cases(singles)
    rows = findings.reproduced(folder, chosen)
    said = {(r["reader"], r["case"]): r for r in rows}
    same = sum(r["same"] for r in rows)
    by = collections.defaultdict(list)
    for r in singles:
        by[r["edit"], r["base"].split("/")[0]].append(r)
    VALID.update(r["answers"]["strict"]["fp"] for r in singles if r["edit"] == "nothing")
    assert all(r["answers"]["openssl"]["verdict"] == r["answers"]["openssl-retain"]["verdict"] for r in singles), "show the retain_seed=no column again"
    labels = collections.Counter(f["label"] for f in found["findings"])
    bugs, choices, unclear = (labels[x] for x in LABEL)

    def table(edit, kind):
        return [(edits.EDITS[edit].text, scope(g["records"]), g) for g in merge(by[edit, kind])]

    # ---- One page for each finding
    pages, parts = Path("docs/findings"), collections.defaultdict(list)
    pages.mkdir(parents=True, exist_ok=True)
    for old in pages.glob("F*.md"):
        old.unlink()
    for f in found["findings"]:
        rows_of = [x for c in f["cases"] for x in table(c["edit"], c["kind"])]
        (pages / f"{f['id']}.md").write_text(markdown(f, rules, rows_of, said), encoding="utf-8", newline="\n")
        first = next(c for c in f["cases"] if c["name"] == f["first"])
        quotes = "".join(f"<blockquote><p>{k.esc(a)}<br><cite>{k.esc(b)}</cite></p></blockquote>" for a, b in (quote(rules[r]) for r in f["rules"]))
        own = k.table(["Library", "Command", "It says"], [(n, k.raw(f"<code>{k.esc(c)}</code>"), v["tool"] if v else "not run") for n, c, v in tools(first, said)])
        parts[f["label"]].append(
            f'<details class="finding" id="{f["id"]}"><summary><b>{f["id"]}</b> {k.esc(f["title"])}</summary>{k.p(f["why"])}<p><b>What it means.</b> {k.esc(f["means"])}</p>'
            f"<h4>The sentences that decide it</h4>{quotes}<h4>What the libraries say</h4>{k.grid(COLUMNS, [(f'{t} ({s})', cells(g)) for t, s, g in rows_of], corner='Change')}"
            f"<h4>The smallest file, tried with each library's own tool</h4><p><code>results/cases/{f['first']}.der</code>, {first['bytes']:,} bytes</p>{own}</details>")

    overview = k.grid(COLUMNS, [(f"{f['id']} · {f['title']} ({LABEL[f['label']].lower()})", cells({"letters": next(c for c in f["cases"] if c["name"] == f["first"])["pattern"].split(":")[0],
                      "records": [chosen[tuple(f["first"].rsplit(".", 1))]]})) for f in found["findings"]], corner="Finding, shown on its smallest file", legend=LEGEND)
    for f in found["findings"]:
        overview = overview.replace(f">{f['id']} · ", f'><a href="#{f["id"]}">{f["id"]}</a> · ')

    # ---- Which files each library can open at all
    valid = {r["base"]: r["pattern"] for r in singles if r["edit"] == "nothing"}
    support = []
    for family in ("ML-DSA", "ML-KEM"):
        sizes = [a for a in files.SIZES if a.startswith(family)]
        for kind, form in [("private", x) for x in files.FORMS] + [("public", ""), ("cert", "")]:
            line = []
            for i in SHOWN:
                yes = [a.split("-")[2] for a in sizes if valid["/".join(x for x in (kind, a, form) if x)][i] == "A"]
                line.append(("good", "All sizes") if len(yes) == 3 else ("info", " and ".join(yes)) if yes else STATE["u"])
            support.append((f"{family} {KIND[kind]}" + (f": {FORM[form]}" if form else ""), line))
    swap = [(f"{dispatch.READERS[e['writer']][3]}, {e['alg']}: {FORM.get(e['form'], e['form'].replace('+public', ' with public key field'))}",
             [("good", "Opens") if e["opens"][READERS[i]] else ("unknown", "No " + e["alg"]) if valid[f"private/{e['alg']}/seed"][i] == "u" else ("bad", "Fails") for i in SHOWN]) for e in exchange]

    every = [(f"{edits.EDITS[e].text} ({scope(g['records'])})", cells(g)) for (e, kind), records in by.items() for g in merge(records)]
    explained = sorted(((n, i) for i, n in mixes["explained"].items() if i != "?"), reverse=True)
    names = {f["id"]: f["title"] for f in found["findings"]}
    lead = (f"We made {found['singles']} files, most of them slightly wrong, and gave the same bytes to five libraries and one strict reader. On {found['disagreeing']} files they disagree. "
            f"Of the {len(found['findings'])} causes, {bugs} breaks a rule, {choices} are choices that the standards allow, and in {unclear} the standards don't say what a reader must do.")
    html = k.page("Where crypto libraries disagree about the same key file", lead,
        k.tiles([(found["singles"], "files sent to every reader", f"On {found['disagreeing']} of them the readers disagree"),
                 (f"{bugs} / {choices} / {unclear}", "bug / allowed choice / unclear rule", f"The {len(found['findings'])} findings, sorted by the sentence that decides them"),
                 (mixes["applicable"], "random mixes of two to four changes", f"In {mixes['minutes']} minutes, without a crash"),
                 (f"{same} of {len(rows)}", "answers confirmed with the libraries' own tools", "The rest is explained below")]),
        k.section("The findings at a glance", overview, note="Each row is the smallest file that shows the finding. OpenSSL was asked with default settings and with two others. With retain_seed=no it never answered differently, so that column is left out."),
        k.section("The one that breaks a rule" if bugs == 1 else "Bugs", k.raw(STYLE + "".join(parts["bug"]))),
        k.section("Choices that the standards allow", k.raw("".join(parts["allowed choice"])), note="A sentence with SHOULD, should or MAY leaves it to the library."),
        k.section("Rules that don't say what a reader must do", k.raw("".join(parts["unclear rule"])),
                  note="The standard says how the file must look. It doesn't say what happens to a file that breaks the rule, or two sentences point in different directions."),
        k.section("Even without a change, the libraries don't read the same files", k.grid(COLUMNS, support, corner="Valid file"),
                  note="These gaps are never counted as a refusal. A private key can be stored as a seed, as an expanded key, or as both."),
        k.section("A new private key from one library, opened by the others", k.grid(COLUMNS, swap, corner="Written by, and in which form"),
                  note="Each library wrote a new key the way it does if nobody sets an option. Only the seed opens everywhere."),
        k.section("Random mixes bring the same causes back", k.bars([(f"{i} {names[i]}", n) for n, i in explained[:10]], series=("Mixes",)),
                  f"{mixes['applicable']:,} mixes of two to four changes ran in {mixes['minutes']} minutes. {mixes['disagreements']:,} of them made the readers disagree. The minimiser cut {mixes['one']:,} of these to a single change. "
                  f"The chart shows the ten most frequent. The other {mixes['several']:,} need two or more changes together, because each change is refused by other libraries.",
                  f"In {mixes['as_predicted']:,} mixes every library did what the single changes predict. In {mixes['undone']:,} one change undid or replaced another. In {mixes['interplay']:,} two changes together were judged differently than each alone."),
        k.section("Every change by library", k.raw(f'<details><summary>Show all {len(every)} rows</summary>{k.grid(COLUMNS, every, corner="Change", legend=LEGEND)}</details>'),
                  note="Files that all libraries treat alike share a row."),
        k.section("How it was measured",
            k.raw("<ol><li>Valid keys and certificates come from the example seed in the RFCs. The 24 key files equal the ones printed there, byte for byte.</li>"
                  "<li>An editor makes one named change and repairs the lengths around it.</li><li>A dispatcher sends the same bytes to every reader, with a limit of 5 seconds.</li>"
                  "<li>Each reader loads the file, uses the key once, and returns its verdict and a fingerprint of the public key.</li><li>A comparator looks for different verdicts, and separately for different fingerprints.</li>"
                  "<li>A minimiser cuts each case to the smallest set of changes.</li><li>Each finding was compared with the text of the standards. Its label is a judgement that rests on the quoted sentences.</li></ol>"),
            k.table(["Reader", "Version"], [(dispatch.READERS[r][3], v["version"]) for r, v in versions["readers"].items() if r not in ("openssl-prefer", "openssl-retain")]),
            f"Then each library's own command, or a program of a few lines, read the {len(chosen)} smallest files again. {same} of {len(rows)} answers were the same. {len(rows) - same} differ because openssl verify also looks at the key usage, and our reader only loads the certificate and checks its signature."),
        k.section("Limits",
            k.raw("<ul><li>One version of each library was tested, with default settings apart from the two OpenSSL switches.</li><li>The labels bug, allowed choice and unclear rule are our reading of the text. The deciding sentences are quoted so that you can check them.</li>"
                  f"<li>The random part ran for {mixes['minutes']} minutes. A longer run may find more.</li><li>A certificate is loaded and its own signature is checked. No chain is built, and no name or date is checked.</li>"
                  f"<li>{held} findings are held back until the maintainers have been told.</li></ul>") if held else ""),
        k.raw(SCRIPT), project=TITLE, links=[("The story", "story.html"), ("The code", CODE), ("All projects", SITE)],
        tagline="Identical post-quantum key and certificate files, five crypto libraries and a strict reader, and where they disagree")
    Path("results.html").write_text(html, encoding="utf-8", newline="\n")
    pictures.build(found)
    if Path("results/tests.txt").exists():
        text = json.dumps(project(found, mixes, held, Path("results/tests.txt").read_text(encoding="utf-8")), indent=2, ensure_ascii=False)
        Path("project.json").write_text(text + "\n", encoding="utf-8", newline="\n")
    print(f"results.html: {len(html) // 1024} KB, {len(found['findings'])} findings, {len(every)} rows in the full grid")
