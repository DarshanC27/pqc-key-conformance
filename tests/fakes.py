"""Small readers with a planted fault. They speak the same protocol as the real ones and run inside the test program."""
import json, socketserver, struct, threading, time


def _take(stream, n):
    data = stream.read(n)
    if len(data) != n:
        raise EOFError
    return data


class Fake:
    """answer(kind, data) returns the reply as a dictionary, or bytes to send as they are, or None to close the connection."""

    def __init__(self, answer):
        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                try:
                    while True:
                        size, kind = struct.unpack(">IB", _take(self.rfile, 5))
                        reply = answer(kind & 15, _take(self.rfile, size))
                        if reply is None:
                            return
                        self.wfile.write(reply if isinstance(reply, bytes) else json.dumps(reply).encode() + b"\n")
                except (EOFError, OSError):
                    pass

        class Server(socketserver.ThreadingTCPServer):
            daemon_threads = allow_reuse_address = True

        self.server = Server(("127.0.0.1", 0), Handler)
        self.address = f"127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


def says(verdict, fp="", pair=True):
    return {"verdict": verdict, "step": "use", "alg": "", "fp": fp, "pair": pair, "rest": 0, "error": ""}


def careless(kind, data):
    """Accepts everything it is given."""
    return says("accept", "c" * 64)


def cuts_off(kind, data):
    """Breaks off in the middle of its answer, as a crash would."""
    return None if kind == 0 else b'{"verdict": "acc'


def talks_nonsense(kind, data):
    return {"verdict": "maybe"}


def falls_asleep(kind, data):
    time.sleep(30)
