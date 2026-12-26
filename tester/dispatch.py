"""Send identical bytes to every reader, with a time limit, and collect what they say.

A reader that says nothing (stopped, crashed or too slow) is recorded as "no_answer". It is never turned into "reject".
"""
import json, socket, struct, time
from concurrent.futures import ThreadPoolExecutor

PORT, LIMIT = 7000, 5.0
READERS = {  # column: (address, setting, library, short label)
    "openssl": ("10.77.2.21", 0x00, "OpenSSL", "OpenSSL"),
    "openssl-prefer": ("10.77.2.21", 0x10, "OpenSSL", "OpenSSL prefer_seed=no"),
    "openssl-retain": ("10.77.2.21", 0x20, "OpenSSL", "OpenSSL retain_seed=no"),
    "bouncycastle": ("10.77.2.22", 0, "Bouncy Castle", "Bouncy Castle"),
    "go": ("10.77.2.23", 0, "Go", "Go"),
    "rustcrypto": ("10.77.2.24", 0, "RustCrypto", "RustCrypto"),
    "pyca": ("10.77.2.25", 0, "Python cryptography", "Python cryptography"),
    "strict": ("10.77.2.26", 0, "Strict reader", "Strict reader")}
READERS_ORDER = list(READERS)
VERDICTS = ("accept", "reject", "unsupported", "no_answer")


def silence(why):
    return {"verdict": "no_answer", "step": "load", "alg": "", "fp": "", "pair": None, "rest": 0, "error": why}


class Link:
    """One connection to one reader. It is opened when needed and kept for the next file."""

    def __init__(self, address, setting=0, port=PORT, limit=LIMIT):
        self.where, self.setting, self.limit = (address, port), setting, limit
        self.socket = self.lines = None
        self.away_until = 0.0

    def close(self):
        if self.socket:
            self.socket.close()
        self.socket = self.lines = None

    def _once(self, kind, data):
        if self.socket is None:
            self.socket = socket.create_connection(self.where, timeout=min(1.5, self.limit))
            self.socket.settimeout(self.limit)
            self.socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.lines = self.socket.makefile("rb")
        self.socket.sendall(struct.pack(">IB", len(data), kind | self.setting) + data)
        line = self.lines.readline()
        if not line.endswith(b"\n"):
            raise ConnectionError("the connection closed without an answer")
        return json.loads(line)

    def ask(self, kind, data):
        """Ask once. If nothing comes back, ask once more on a new connection, so that a crash in an earlier file isn't blamed on this one."""
        why = "not reachable"
        if time.monotonic() < self.away_until:
            return silence(why)
        for _ in range(2):
            try:
                answer = self._once(kind, data)
                return answer if kind == 0 or answer.get("verdict") in VERDICTS else silence("an answer that isn't one of the four")
            except TimeoutError:
                why = f"nothing within {self.limit:g} seconds"
            except (OSError, ValueError) as e:
                why = str(e) or type(e).__name__
            reached = self.socket is not None
            self.close()
            if not reached:
                self.away_until = time.monotonic() + 3
                return silence(f"not reachable: {why}")
        return silence(why)


class Dispatcher:
    def __init__(self, readers=None, limit=LIMIT):
        self.links = {}
        for name, spec in (readers or READERS).items():
            address, setting = spec[:2]
            host, _, port = address.partition(":")
            self.links[name] = Link(host, setting, int(port or PORT), limit)
        self.pool = ThreadPoolExecutor(len(self.links))

    def ask(self, kind, data):
        """The same bytes object goes to every reader. Returns {reader: answer}."""
        jobs = {name: self.pool.submit(link.ask, kind, data) for name, link in self.links.items()}
        return {name: job.result() for name, job in jobs.items()}

    def wait(self, seconds=60):
        """Wait until every reader is up. Returns {reader: {library, version}}."""
        end, up = time.monotonic() + seconds, {}
        while time.monotonic() < end:
            for name, link in self.links.items():
                if name not in up:
                    link.away_until = 0
                    answer = link.ask(0, b"")
                    if "library" in answer:
                        up[name] = answer
            if len(up) == len(self.links):
                break
            time.sleep(0.3)
        return up

    def close(self):
        for link in self.links.values():
            link.close()
        self.pool.shutdown(wait=False)
