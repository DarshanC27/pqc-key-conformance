"""One command for the whole project (Windows, macOS or Linux; needs Python 3 and Docker).

  python run.py          everything: images, tests, all single changes, 11 minutes of random mixes, report (about 25 minutes)
  python run.py quick    a small complete version, kept apart in results/work (a few minutes)
  python run.py tests    only the tests
  python run.py report   only rebuild the pages from the saved results
  python run.py quotes   compare every quoted rule with the original standards (uses the internet)
  python run.py stop     remove the containers and the network, if a run was cut off

Each library runs in its own container, on a network that can't reach the internet. Only making the images uses the internet.
"""
import hashlib, json, os, re, subprocess, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PREFIX, NET = "pqclab-p02-", "pqclab-p02-net"
RANDOM_SECONDS = 660
CLASS = r"\b(?:[a-z]\w*\.)+[A-Z]\w*(?:Exception|Error): "        # names of Java classes, which say nothing about the file
READERS = {"openssl": (21, 128), "bouncycastle": (22, 320), "go": (23, 128), "rustcrypto": (24, 128), "pyca": (25, 160), "strict": (26, 200)}
sys.stdout.reconfigure(encoding="utf-8", line_buffering=True)


def docker(*args, check=True, quiet=False):
    r = subprocess.run(["docker", *map(str, args)], capture_output=quiet, text=True, encoding="utf-8", errors="replace")
    if check and r.returncode:
        sys.exit(f"docker {args[0]} failed\n{(r.stdout or '') + (r.stderr or '') if quiet else ''}")
    return r


def images():
    """Build what is missing or has changed. Set EXTRA_CA_CERT to a certificate file if your antivirus or proxy signs web traffic again."""
    ca = os.environ.get("EXTRA_CA_CERT")
    for name in READERS:
        folder, tag = ROOT / "readers" / name, f"{PREFIX}{name}:1"
        content = hashlib.sha256()
        for p in sorted(x for x in folder.rglob("*") if x.is_file()):
            content.update(p.relative_to(folder).as_posix().encode() + p.read_bytes().replace(b"\r\n", b"\n"))
        content = content.hexdigest()
        r = docker("image", "inspect", "-f", '{{index .Config.Labels "content"}}', tag, check=False, quiet=True)
        if r.stdout.strip() == content:
            continue
        print(f"building {tag} …")
        began = time.time()
        docker("build", "-q", *(["--secret", f"id=extra_ca,src={ca}"] if ca else []), "--label", f"content={content}", "-t", tag, folder, quiet=True)
        print(f"  {time.time() - began:.0f} s")


def box(name, address, memory, image, *command, options=(), background=False):
    """One container: fixed address, no way out, no rights, limited memory and processors."""
    return ["run", "--name", PREFIX + name, "--network", NET, "--ip", f"10.77.2.{address}", "--memory", f"{memory}m", "--cpus", "4",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges", *(["-d", "--restart", "always"] if background else ["--rm"]),
            *options, f"{PREFIX}{image}:1", *command]


def start():
    stop()
    docker("network", "create", "--internal", "--subnet", "10.77.2.0/24", NET, quiet=True)
    for name, (address, memory) in READERS.items():
        docker(*box(name, address, memory, name, options=["--read-only", "--tmpfs", "/tmp:size=16m"], background=True), quiet=True)


def stop():
    old = docker("ps", "-aq", "--filter", f"name=^{PREFIX}", quiet=True).stdout.split()
    if old:
        docker("rm", "-f", *old, quiet=True)
    docker("network", "rm", NET, check=False, quiet=True)


def mount():
    """The project folder at /work. On Linux the container runs as the folder's owner, or it couldn't write the results."""
    owner = ["--user", f"{os.getuid()}:{os.getgid()}"] if hasattr(os, "getuid") else []
    return [*owner, "-e", "HOME=/tmp", "-v", f"{ROOT}:/work", "-w", "/work"]


def tester(*command, check=True):
    """Run a part of the tester next to the readers."""
    return docker(*box("tester", 10, 700, "strict", "python", *command, options=mount()), check=check)


def offline(*command, quiet=False):
    """The same without any network, for work on saved results."""
    return docker("run", "--rm", "--name", PREFIX + "offline", "--network", "none", "--memory", "500m", "--cpus", "4", "--cap-drop", "ALL",
                  *mount(), f"{PREFIX}strict:1", "python", *command, quiet=quiet)


def reproduce(folder="results"):
    """Give every saved case to each library's own command, or to a program of a few lines, without the tester or the network."""
    for name in READERS:
        if name == "strict":
            continue
        lines = docker("run", "--rm", "--name", f"{PREFIX}repro-{name}", "--network", "none", "--memory", "300m", "--cpus", "2", "--cap-drop", "ALL",
                       "-v", f"{ROOT / folder}:/r:ro", f"{PREFIX}{name}:1", "sh", f"/r/reproduce/{name}.sh", quiet=True).stdout
        (ROOT / folder / "reproduce" / f"{name}.txt").write_text(re.sub(CLASS, "", lines), encoding="utf-8", newline="\n")


def exchange():
    """Each library writes a new private key with its own tool, and all of them try to open it. The keys stay in results/work/, which Git ignores."""
    folder = ROOT / "results" / "work" / "exchange"
    folder.mkdir(parents=True, exist_ok=True)
    writers = json.loads(offline("-c", "import json; from tester.exchange import WRITERS; print(json.dumps(WRITERS))", quiet=True).stdout)
    for name, commands in writers.items():
        for alg, command in commands.items():
            r = subprocess.run(["docker", "run", "--rm", "--name", f"{PREFIX}write", "--network", "none", "--memory", "300m", "--cpus", "2", "--cap-drop", "ALL",
                                f"{PREFIX}{name}:1", "sh", "-c", command], stdout=subprocess.PIPE, check=True)
            (folder / f"{name}.{alg}.der").write_bytes(r.stdout)
    tester("-m", "tester", "exchange")


def everything():
    images()
    start()
    try:
        tests()
        tester("-m", "tester", "singles")
        exchange()
        tester("-m", "tester", "random", str(RANDOM_SECONDS))
        offline("-m", "tester", "findings")
        reproduce()
        offline("-m", "tester", "report")
    finally:
        stop()


def quick():
    """Two sizes instead of six and one minute of random mixes. The saved full results stay as they are."""
    images()
    start()
    try:
        tester("-m", "tester", "quick")
    finally:
        stop()


def tests():
    """All tests, including the ones that stop and freeze a reader. The result is saved in results/tests.txt."""
    images()
    if not docker("ps", "-q", "--filter", f"name=^{PREFIX}strict$", quiet=True).stdout.strip():
        start()
    log = ROOT / "results" / "tests.txt"
    lines = []
    for what, before, after in (("main", None, None), ("stopped", ("stop", "-t", "0"), ("start",)), ("frozen", ("pause",), ("unpause",))):
        if before:
            docker(*before, PREFIX + "go", quiet=True)
        r = docker(*box("tester", 10, 700, "strict", "python", "-m", "tests", what, options=mount()), check=False, quiet=True)
        if after:
            docker(*after, PREFIX + "go", quiet=True)
        print(r.stdout, end="")
        if r.returncode not in (0, 1):
            print(r.stderr)
        lines += [x for x in r.stdout.splitlines() if x.startswith(("ok ", "FAILED ", "skipped "))] or [f"FAILED {what}: the tests did not run"]
    count = {w: sum(x.startswith(w) for x in lines) for w in ("ok", "FAILED", "skipped")}
    first = f"{count['ok']} passed, {count['FAILED']} failed, {count['skipped']} skipped"
    log.write_text(first + "\n\n" + "\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print("\n" + first)
    return count["FAILED"] == 0


if __name__ == "__main__":
    what = sys.argv[1] if len(sys.argv) > 1 else "all"
    if what == "all":
        everything()
    elif what == "quick":
        quick()
    elif what == "tests":
        try:
            good = tests()
        finally:
            stop()
        sys.exit(0 if good else 1)
    elif what == "report":
        images()
        offline("-m", "tester", "report")
    elif what == "quotes":
        sys.exit(subprocess.run([sys.executable, str(ROOT / "rules" / "check_quotes.py")]).returncode)
    elif what == "stop":
        stop()
    else:
        sys.exit(__doc__)
