"""One command for the whole project (Windows, macOS or Linux; needs Python 3 and Docker).

  python run.py          everything: images, tests, all single changes, 11 minutes of random mixes, report (about 25 minutes)
  python run.py quick    a small complete version, kept apart in results/work (a few minutes)
  python run.py tests    only the tests
  python run.py report   only rebuild the pages from the saved results
  python run.py quotes   compare every quoted rule with the original standards (uses the internet)
  python run.py stop     remove the containers and the network, if a run was cut off

Each library runs in its own container, on a network that can't reach the internet. Only making the images uses the internet.
"""
import os, subprocess, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PREFIX, NET = "pqclab-p02-", "pqclab-p02-net"
READERS = {"openssl": (21, 128), "bouncycastle": (22, 320), "go": (23, 128), "rustcrypto": (24, 128), "pyca": (25, 160), "strict": (26, 200)}
sys.stdout.reconfigure(encoding="utf-8", line_buffering=True)


def docker(*args, check=True, quiet=False):
    r = subprocess.run(["docker", *map(str, args)], capture_output=quiet, text=True, encoding="utf-8", errors="replace")
    if check and r.returncode:
        sys.exit(f"docker {args[0]} failed\n{(r.stdout or '') + (r.stderr or '') if quiet else ''}")
    return r


def images():
    """Build what is missing. Set EXTRA_CA_CERT to a certificate file if your antivirus or proxy signs web traffic again."""
    ca = os.environ.get("EXTRA_CA_CERT")
    for name in READERS:
        folder = ROOT / "readers" / name
        tag = f"{PREFIX}{name}:1"
        newest = max(p.stat().st_mtime for p in folder.rglob("*") if p.is_file())
        r = docker("image", "inspect", "-f", "{{.Metadata.LastTagTime.Unix}} {{.Id}}", tag, check=False, quiet=True)
        if r.returncode == 0 and float(r.stdout.split()[0]) > newest:
            continue
        print(f"building {tag} …")
        t = time.time()
        docker("build", "-q", *(["--secret", f"id=extra_ca,src={ca}"] if ca else []), "-t", tag, folder, quiet=True)
        print(f"  {time.time() - t:.0f} s")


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


def tester(*command, check=True):
    """Run a part of the tester next to the readers, with the project folder mounted."""
    owner = ["--user", f"{os.getuid()}:{os.getgid()}"] if hasattr(os, "getuid") else []
    return docker(*box("tester", 10, 700, "strict", "python", *command, options=[*owner, "-e", "HOME=/tmp", "-v", f"{ROOT}:/work", "-w", "/work"]), check=check)


def offline(*command):
    """The same without any network, for work on saved results."""
    owner = ["--user", f"{os.getuid()}:{os.getgid()}"] if hasattr(os, "getuid") else []
    return docker("run", "--rm", "--name", PREFIX + "offline", "--network", "none", "--memory", "500m", "--cpus", "4", "--cap-drop", "ALL", *owner,
                  "-e", "HOME=/tmp", "-v", f"{ROOT}:/work", "-w", "/work", f"{PREFIX}strict:1", "python", *command)
