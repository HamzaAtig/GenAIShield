"""Runs on the Mac, one process per connection. The only exit of the lab.

QEMU gives it the connection on standard input and output.

  model_relay.py <host> <port>          TLS only: connects only if the handshake names <host>,
                                        because the same address can serve other sites.
  model_relay.py <host> <port> plain    no check: for a fixed local port in clear (a local model).
                                        Never point this at a shared or public address.
"""
import os
import select
import socket
import sys


def server_name(hello):
    """Name asked in a TLS ClientHello, or None."""
    try:
        if hello[0] != 22 or hello[5] != 1:
            return None
        i = 43
        i += 1 + hello[i]
        i += 2 + int.from_bytes(hello[i:i + 2], "big")
        i += 1 + hello[i]
        end = i + 2 + int.from_bytes(hello[i:i + 2], "big")
        i += 2
        while i + 4 <= min(end, len(hello)):
            kind, size = int.from_bytes(hello[i:i + 2], "big"), int.from_bytes(hello[i + 2:i + 4], "big")
            if kind == 0:
                length = int.from_bytes(hello[i + 7:i + 9], "big")
                return hello[i + 9:i + 9 + length].decode("ascii")
            i += 4 + size
    except (IndexError, UnicodeDecodeError):
        pass
    return None


def first_record():
    data = b""
    while len(data) < 5 or len(data) < 5 + int.from_bytes(data[3:5], "big"):
        more = os.read(0, 65536)
        if not more or len(data) > 20000:
            break
        data += more
    return data


def pipe(remote):
    while True:
        for ready in select.select([0, remote], [], [])[0]:
            data = os.read(0, 65536) if ready == 0 else remote.recv(65536)
            if not data:
                return
            if ready == 0:
                remote.sendall(data)
            else:
                while data:
                    data = data[os.write(1, data):]


def main():
    host = sys.argv[1]
    port = int(sys.argv[2])
    plain = len(sys.argv) > 3 and sys.argv[3] == "plain"
    hello = b"" if plain else first_record()
    if not plain and server_name(hello) != host:
        sys.exit("relay: refused, the handshake does not name " + host)
    remote = socket.create_connection((host, port), timeout=20)
    remote.settimeout(None)
    if hello:
        remote.sendall(hello)
    pipe(remote)


if __name__ == "__main__":
    main()
