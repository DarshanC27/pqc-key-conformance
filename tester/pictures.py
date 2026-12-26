"""The architecture picture and the picture story. Numbers come in from the saved run."""
import collections, sys
from pathlib import Path
sys.path.insert(0, "tools")
import archkit
import drawing as d
import storykit


def architecture():
    return archkit.diagram(
        "A valid key gets one change, six readers get the same bytes, and every disagreement is cut down and compared with the standard",
        {"files": (0, 0, "Valid files", "Keys and certificates from the example seed in the RFCs"), "editor": (1, 0, "DER editor", "Makes one named change and repairs the lengths"),
         "send": (2, 0, "Dispatcher", "Same bytes for everyone, five seconds each"),
         "readers": (3, 0, "Six readers", "OpenSSL, Bouncy Castle, Go, RustCrypto, Python cryptography, strict reader"),
         "compare": (3, 1, "Comparator", "Different verdicts? Different keys?"), "small": (2, 1, "Minimiser", "Finds the smallest set of changes"),
         "rules": (1, 1, "Rule table", "Quotes from the RFCs and FIPS"), "report": (0, 1, "Findings", "Bug, allowed choice or unclear rule")},
        [("files", "editor", "1"), ("editor", "send", "2"), ("send", "readers", "3"), ("readers", "compare", "4"), ("compare", "small", "5"), ("small", "rules", "6"), ("rules", "report", "7")],
        [("Internal network 10.77.2.0/24, one container for each reader", 2, 0, 3, 0)])


def key(mood="happy", col=d.SUN):
    """Kiki: a key with a face."""
    return (d.P("M-20 -78 V-8 H8 V-26 H26 V-44 H8 V-78 Z", col) + d.C(0, -128, 62, col) + d.C(0, -176, 9, d.WHITE, 5) + d.face(0, -122, .95, mood))


def judges():
    kinds = (("bear", "happy"), ("cat", "happy"), ("panda", "happy"), ("frog", "happy"), ("pig", "happy"), ("bunny", "happy"))
    return "".join(d.g(-150 + 150 * (i % 3), -165 + 165 * (i // 3), .72, d.animal(k, m, shirt=d.DARK)) for i, (k, m) in enumerate(kinds))


def story(found):
    labels = collections.Counter(f["label"] for f in found["findings"])
    total = len(found["findings"])
    fox, dog, owl, puzzle = d.animal("fox", "sneaky"), d.animal("dog", hat="post"), d.animal("owl"), d.machine()
    return storykit.story(
        "The Six Judges and the Wobbly Key",
        [(key(), "Kiki", "She is a key that keeps secrets.", "A post-quantum private key file"), (fox, "Fiddle", "He changes one tiny thing.", "The DER editor"),
         (dog, "Posty", "He brings everyone the same key.", "The dispatcher"), (d.g(0, -10, .5, judges()), "The six judges", "They say yes or no.", "Five crypto libraries, such as OpenSSL, and a strict reader"),
         (owl, "Olive", "She spots answers that differ.", "The comparator"), (d.book(m="happy"), "The rule book", "It says how a key must look.", "The standards, RFC 9881 and RFC 5280")],
        {"kiki": (0, 0, 1, key(), .68, "Kiki", "Valid key file"), "fox": (1, 0, 1, fox, .7, "Fiddle", "DER editor"), "dog": (2, 0, 1, dog, .7, "Posty", "Dispatcher"),
         "judges": (3, 0, 1, judges(), .44, "Six judges", "Five libraries, one strict reader"), "owl": (3, 1, 1, owl, .7, "Olive", "Comparator"), "small": (2, 1, 1, puzzle, .78, "Small puzzle", "Minimiser"),
         "book": (1, 1, 1, d.book(m="happy"), .8, "Rule book", "RFC 9881, RFC 5280"), "end": (0, 1, 1, d.shield(), .8, "Who is right?", "Bug, choice or unclear rule")},
        [("kiki", "fox"), ("fox", "dog"), ("dog", "judges"), ("judges", "owl"), ("owl", "small"), ("small", "book"), ("book", "end")],
        [("We give Fiddle a good key.", "Valid keys and certificates are the starting files.", "kiki fox"),
         ("Fiddle changes one tiny thing.", "The DER editor makes one named change and repairs the lengths.", "fox dog"),
         ("Posty gives all six judges the same key.", "The dispatcher sends identical bytes to all six readers, with a time limit.", "dog judges"),
         ("Each judge says yes or no, and why.", "Each reader returns a verdict, the step it reached and a fingerprint of the key.", "judges owl"),
         ("Olive picks out the answers that differ.", "The comparator flags different verdicts and different fingerprints.", "owl small"),
         ("We make the puzzle as small as we can.", "The minimiser cuts each case to its smallest cause.", "small book"),
         ("The rule book says who is right.", "Each finding is compared with the RFC: bug, allowed choice or unclear rule.", "book end")],
        ("Who was right?", f"{total} kinds of disagreement in a saved run with {found['singles']} files.",
         [storykit.card(d.animal("bear", "happy", pose="up", shirt=d.DARK), "The rules allow both", f"{labels['allowed choice']} of {total}", "Allowed choice: the standard leaves it to the library"),
          storykit.card(d.book(), "The book doesn't say", f"{labels['unclear rule']} of {total}", "Unclear rule: the standard doesn't say what a reader must do"),
          storykit.card(d.animal("frog", "sad", shirt=d.DARK), "A judge got it wrong", f"{labels['bug']} of {total}", "Bug: the library loads a different key than the one in the file")]),
        ("A different answer is not always a mistake. Sometimes the rules allow both.", "One version of each library was tested, and the labels are our reading of the standards.",
         d.g(-90, 0, 1, key()) + d.g(110, 0, .9, d.animal("owl", pose="wave")), "Kiki and Olive wave."))


def build(found):
    Path("docs/architecture.svg").write_text(architecture(), encoding="utf-8", newline="\n")
    Path("story.html").write_text(story(found), encoding="utf-8", newline="\n")
