"""Compare every quote in rules.yaml with the published document, word for word.

    python rules/check_quotes.py            download the RFCs and check their quotes
    python rules/check_quotes.py FOLDER     use rfc9881.txt, fips203.txt and so on from this folder, and download only what is missing

NIST publishes FIPS 203 and 204 as PDF files only. Their quotes are checked if the folder holds the text of these files, and are skipped otherwise."""
import re, sys, urllib.request
from pathlib import Path

HERE = Path(__file__).parent


def rules():
    """The few lines of YAML this needs, so that it runs without any package."""
    out = []
    for line in (HERE / "rules.yaml").read_text(encoding="utf-8").splitlines():
        m = re.match(r'(?:- |  )(\w+): (.*)$', line)
        if m:
            if m[1] == "id":
                out.append({})
            out[-1][m[1]] = m[2][1:-1].replace('\\"', '"') if m[2].startswith('"') else m[2]
    return out


def words(text):
    """One space between words, without page headers and footers, the bars beside a note, or the dashes of an ASN.1 comment."""
    text = re.sub(r"\n+[^\n]*\[Page \d+\]\n\f?\n?RFC \d+ [^\n]*\d{4}\n+", "\n", text)
    text = re.sub(r"^ *(?:\||--) ", " ", text, flags=re.M)
    text = text.translate({0x201C: '"', 0x201D: '"', 0x2018: "'", 0x2019: "'", 0xA0: " ", 0x2011: "-", 0xAD: None})
    return " ".join(text.split())


def section(text, number):
    """The text of one section, so that a quote from another place is noticed."""
    title = rf"Appendix {number}\.|{number}\.  " if number.isalpha() else re.escape(number) + r"\.? "
    starts = [m.start() for m in re.finditer(rf"^(?:{title})", text, re.M)]
    if not starts:
        return None
    depth = number.count(".")
    after = re.compile(r"^(?:Appendix )?(?:\d+|[A-Z])(?:\.\d+){0,%d}\.  ?\S" % depth, re.M)
    end = next((m.start() for m in after.finditer(text, starts[-1] + 5)), len(text))
    return text[starts[-1]:end]


def main():
    folder = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    found, missing, skipped, texts = 0, [], [], {}
    for r in rules():
        if r["level"] == "none":
            continue
        name = r["source"].replace(" ", "").lower()
        if name not in texts:
            local = folder / f"{name}.txt" if folder else None
            if local and local.exists():
                texts[name] = local.read_text(encoding="utf-8", errors="replace")
            elif name.startswith("rfc"):
                with urllib.request.urlopen(f"https://www.rfc-editor.org/rfc/{name}.txt", timeout=60) as reply:
                    texts[name] = reply.read().decode("utf-8", "replace")
            else:
                texts[name] = None
        text = texts[name]
        if text is None:
            skipped.append(r["id"])
            continue
        part = section(text, r["section"]) if name.startswith("rfc") else text
        if part and words(r["quote"]) in words(part):
            found += 1
        else:
            missing.append(f"{r['id']} ({r['source']} section {r['section']})" + (" is in the document, but not in that section" if words(r["quote"]) in words(text) else ""))
    print(f"{found} quotes found word for word, {len(missing)} not found, {len(skipped)} skipped")
    for m in missing:
        print("not found:", m)
    if skipped:
        print("skipped (no text version of the PDF at hand):", ", ".join(skipped))
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
