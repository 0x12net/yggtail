"""Hold two independent IPv6 TCP sessions across a live manifest update."""
import selectors
import socket
import sys
import threading
import time

REVOKED = 22101
CONTROL = 22102


def serve_peer(conn, port):
    with conn, conn.makefile("rb") as reader:
        for line in reader:
            print(port, line.decode("ascii").rstrip())
            conn.sendall(line)


def server(address):
    with selectors.DefaultSelector() as selector:
        for port in (REVOKED, CONTROL):
            listener = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            listener.bind((address, port))
            listener.listen()
            selector.register(listener, selectors.EVENT_READ, port)
        print("ready")
        while True:
            for event, _ in selector.select():
                conn, _ = event.fileobj.accept()
                threading.Thread(target=serve_peer, args=(conn, event.data), daemon=True).start()


def round_trip(conn, stage):
    message = (stage + "\n").encode("ascii")
    conn.sendall(message)
    response = bytearray()
    while len(response) < len(message):
        chunk = conn.recv(len(message) - len(response))
        if not chunk:
            raise EOFError("echo session closed")
        response.extend(chunk)
    if response != message:
        raise ValueError("bad echo")


def client(host):
    with socket.create_connection((host, REVOKED), timeout=4) as revoked, \
            socket.create_connection((host, CONTROL), timeout=4) as control:
        address = control.getpeername()[0]
        for line in sys.stdin:
            stage = line.strip()
            # Keep the same established socket. A relay transition can cover
            # several TCP retransmissions before its first echo reaches us.
            control.settimeout(20 if stage in ("returned", "switched") else 4)
            start = time.monotonic()
            round_trip(control, stage)
            print(f"{stage}: established control echo in {time.monotonic()-start:.3f}s", file=sys.stderr)
            if stage == "baseline":
                round_trip(revoked, stage)
            else:
                try:
                    round_trip(revoked, stage)
                except (OSError, EOFError):
                    pass
                else:
                    raise RuntimeError("revoked session still usable")
                try:
                    fresh = socket.create_connection((address, REVOKED), timeout=2)
                except OSError:
                    pass
                else:
                    fresh.close()
                    raise RuntimeError("new denied connection succeeded")
                with socket.create_connection((address, CONTROL), timeout=4) as fresh_control:
                    round_trip(fresh_control, stage + "-fresh")
            print("OK", stage)


if __name__ == "__main__":
    {"client": client, "server": server}[sys.argv[1]](sys.argv[2])
