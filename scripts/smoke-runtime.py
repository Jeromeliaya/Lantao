#!/usr/bin/env python3
"""Exercise release binaries: setup/import, name resolution, TCP/QUIC and half-close."""

import argparse
import json
from pathlib import Path
import re
import socket
import socketserver
import subprocess
import tempfile
import threading
import time


TRAILER = b"lantao-response-after-request-eof"


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(65536):
            self.request.sendall(data)
        # The reverse direction must remain writable after request EOF.
        self.request.sendall(TRAILER)


class EchoServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_listener(number, process):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError("Lantao process exited before opening its listener")
        try:
            return socket.create_connection(("127.0.0.1", number), timeout=0.3)
        except OSError:
            time.sleep(0.05)
    raise TimeoutError("Lantao listener did not become ready")


def receive(sock, length):
    result = bytearray()
    while len(result) < length:
        chunk = sock.recv(length - len(result))
        if not chunk:
            raise AssertionError("Unexpected EOF")
        result += chunk
    return bytes(result)


def stop(process):
    process.terminate()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=10)


def smoke(options, directory):
    binaries = options.bin_dir.resolve()

    def command(binary, *args):
        return options.runner + [str(binaries / binary), *args]

    def output(binary, *args):
        return subprocess.check_output(command(binary, *args), text=True,
                                       stderr=subprocess.STDOUT, timeout=30).strip()

    results = {"versions": {}}
    for binary in ("lantao-server", "lantao-client"):
        version = output(binary, "--version")
        if options.expected_version and version != f"{binary} {options.expected_version}":
            raise AssertionError(f"Unexpected version: {version}")
        results["versions"][binary] = version

    with EchoServer(("127.0.0.1", 0), Echo) as target:
        threading.Thread(target=target.serve_forever, daemon=True).start()
        try:
            server_port = port()
            server_directory = directory / "server"
            output("lantao-server", "setup", "--dir", str(server_directory), "--advertise",
                   f"127.0.0.1:{server_port}", "--port", str(server_port), "--allow-private-targets")
            link = output("lantao-server", "link", "--invitation", str(server_directory / "invitation.json"))
            if not link.startswith("lantao://"):
                raise AssertionError("Expected a Lantao invitation")
            with (directory / "server.log").open("wb") as log:
                server = subprocess.Popen(command("lantao-server", "run", "--config",
                                                  str(server_directory / "server.toml")),
                                          stdout=log, stderr=subprocess.STDOUT)
                try:
                    wait_listener(server_port, server).close()
                    for carrier in ("tcp", "quic"):
                        client_port = port()
                        config = directory / f"client-{carrier}.toml"
                        source = link.replace("lantao://", "otter://", 1) if carrier == "tcp" else link
                        args = ["import", source, "--output", str(config), "--socks", f"127.0.0.1:{client_port}"]
                        if carrier == "tcp":
                            args += ["--disable-quic"]
                        output("lantao-client", *args)
                        text, count = re.subn(r"^enable_admin = true$", "enable_admin = false",
                                              config.read_text(), flags=re.M)
                        if count != 1:
                            raise AssertionError("Missing admin configuration")
                        if carrier == "quic":
                            text, count = re.subn(r"^enable_tcp = true$", "enable_tcp = false", text, flags=re.M)
                            if count != 1:
                                raise AssertionError("Missing TCP configuration")
                        config.write_text(text)
                        with (directory / f"client-{carrier}.log").open("wb") as log:
                            client = subprocess.Popen(command("lantao-client", "run", "--config", str(config)),
                                                      stdout=log, stderr=subprocess.STDOUT)
                            try:
                                with wait_listener(client_port, client) as socks:
                                    socks.settimeout(20)
                                    socks.sendall(b"\x05\x01\x00")
                                    assert receive(socks, 2) == b"\x05\x00"
                                    # Domain form exercises musl's resolver, including /etc/hosts.
                                    socks.sendall(b"\x05\x01\x00\x03\x09localhost" +
                                                  target.server_address[1].to_bytes(2, "big"))
                                    reply = receive(socks, 4)
                                    assert reply[:2] == b"\x05\x00", reply
                                    if reply[3] == 1:
                                        receive(socks, 6)
                                    elif reply[3] == 4:
                                        receive(socks, 18)
                                    else:
                                        raise AssertionError("Unexpected SOCKS reply address")
                                    payload = bytes(range(256)) * 1024
                                    socks.sendall(payload)
                                    assert receive(socks, len(payload)) == payload
                                    socks.shutdown(socket.SHUT_WR)
                                    assert receive(socks, len(TRAILER)) == TRAILER, "Lost response after request EOF"
                                    assert socks.recv(1) == b"", "Half-close did not propagate"
                                results[carrier] = {"echo_bytes": len(payload), "half_close": "response-after-eof passed",
                                                    "resolved_name": "localhost", "alternate_carrier": "disabled",
                                                    "invitation_scheme": "otter" if carrier == "tcp" else "lantao"}
                            finally:
                                stop(client)
                finally:
                    stop(server)
        finally:
            target.shutdown()
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--expected-version")
    parser.add_argument("--runner", action="append", default=[], help="Command prefix, e.g. qemu-x86_64-static")
    parser.add_argument("--report", type=Path)
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="lantao-runtime-") as temporary:
        directory = Path(temporary)
        try:
            results = smoke(options, directory)
        except Exception:
            for log in sorted(directory.glob("*.log")):
                print(f"--- {log.name} ---\n{log.read_text(errors='replace')[-12000:]}", flush=True)
            raise
    report = json.dumps(results, indent=2) + "\n"
    if options.report:
        options.report.write_text(report)
    print(report, end="")


if __name__ == "__main__":
    main()
