#!/usr/bin/env python3
"""Run a command while monitoring network traffic with tcpdump.

Usage:

traffic_monitor.py TEST_NAME -- COMMAND [ARGS...]

  Starts tcpdump on every network interface, runs COMMAND, stops tcpdump and
  reports any TCP/UDP traffic seen while COMMAND was running.

  Exit status: COMMAND's own status if it failed, otherwise 1 if traffic was
  detected (or tcpdump could not be started and CI_TCPDUMP_OK_TO_FAIL is not 1),
  otherwise 0.

traffic_monitor.py --self-test

  Sends a deliberate UDP packet to the DNS resolver address 127.0.0.11:53 and
  exits with status 1 if tcpdump did not capture it. It does nothing if
  CI_TCPDUMP_OK_TO_FAIL=1.
"""

from __future__ import annotations

import os
import signal
import socket
import subprocess
import sys
import threading
import time
from dataclasses import dataclass

CI_TCPDUMP_OK_TO_FAIL = os.environ.get("CI_TCPDUMP_OK_TO_FAIL") == "1"
TCPDUMP_READY_TIMEOUT = 5 # Seconds to wait for "listening on".
MAX_KEPT_LINES = 100 # Per tcpdump stream; the rest is read and discarded.
SELF_TEST_PACKET_TIMEOUT = 5 # Seconds to wait for the deliberate packet to show up in --self-test.


@dataclass
class Capture:
    ifname: str
    proc: subprocess.Popen
    traffic: list[str] # stdout: traffic lines
    log: list[str] # stderr: "listening on", summary, errors
    ready: threading.Event
    threads: list[threading.Thread]


def eprint(*args, **kwargs):
    print(*args, file=sys.stderr, flush=True, **kwargs)


def get_interfaces() -> list[str]:
    """Names of all network interfaces, for example: docker0 lo enp3s0."""
    return [name for _, name in socket.if_nameindex()]


def drain_pipe(stream, sink: list[str], ready: threading.Event | None = None) -> None:
    """Drain a pipe until EOF so tcpdump never blocks on a full pipe."""
    with stream:
        for raw in stream:
            line = raw.decode(errors="backslashreplace")
            if len(sink) < MAX_KEPT_LINES:
                sink.append(line)
            if ready is not None and "listening on" in line:
                ready.set()


def start_capture(ifname: str) -> Capture:
    cmd = ["tcpdump", "-nlvX", "--immediate-mode", "-i", ifname]
    if ifname.startswith("lo"):
        # Only report traffic to local interfaces to port 53 (DNS), because
        # that is usually forwarded to upstream resolvers on the internet.
        # In addition, docker runs a local resolver on 127.0.0.11:random_port.
        # libpcap drops outgoing packets on loopback because it sees them
        # again as incoming, so --direction=out would capture nothing here.
        cmd += ["--direction=inout", "(port 53 or host 127.0.0.11) and (tcp or udp)"]
    else:
        cmd += ["--direction=out", "tcp or udp"]

    # The test environment's libraries must not leak into tcpdump via LD_LIBRARY_PATH.
    env = {k: v for k, v in os.environ.items() if k != "LD_LIBRARY_PATH"}

    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    cap = Capture(ifname, proc, [], [], threading.Event(), [])
    cap.threads = [
        threading.Thread(target=drain_pipe, args=(proc.stdout, cap.traffic)),
        threading.Thread(target=drain_pipe, args=(proc.stderr, cap.log, cap.ready)),
    ]
    for t in cap.threads:
        t.start()
    return cap


def wait_ready(cap: Capture) -> bool:
    """Wait until tcpdump prints "listening on" (or exits / times out)."""
    deadline = time.monotonic() + TCPDUMP_READY_TIMEOUT
    while time.monotonic() < deadline:
        if cap.ready.wait(0.1):
            return True
        if cap.proc.poll() is not None: # tcpdump has exited.
            for t in cap.threads: # Let the reader threads drain what is left.
                t.join(timeout=1)
            return cap.ready.is_set()
    return False


def start_all(captures: list[Capture]) -> bool:
    for ifname in get_interfaces():
        try:
            cap = start_capture(ifname)
        except OSError as e:
            eprint(f"Failed to start tcpdump on {ifname}: {e}")
            if not CI_TCPDUMP_OK_TO_FAIL:
                return False
        captures.append(cap)

        if not wait_ready(cap):
            eprint(f"tcpdump did not start capturing packets on {ifname}:")
            eprint("".join(cap.log), end="")
            if not CI_TCPDUMP_OK_TO_FAIL:
                return False
    return True


def stop_capture(cap: Capture) -> None:
    if cap.proc.poll() is None:
        cap.proc.terminate() # SIGTERM: tcpdump prints its summary and exits
    try:
        cap.proc.wait(timeout=10)
    except subprocess.TimeotExpired:
        cap.proc.kill()
        cap.proc.wait()
    for t in cap.threads:
        t.join(timeout=5)


def analyze(cap: Capture, test_name: str) -> bool:
    """Return True if tcpdump saw no TCP/UDP packets."""
    # 0 = clean exit after SIGTERM; anything else (other than our own kill)
    # means tcpdump failed on its own, e.g. no permission to capture.
    if cap.proc.returncode not in (0, -signal.SIGTERM, -signal.SIGKILL):
        if CI_TCPDUMP_OK_TO_FAIL:
            # In some CI environments this script does not run as root, so
            # tcpdump errors out; skip those silently.
            return True
        eprint(f"Error: tcpdump on {cap.ifname} failed (status {cap.proc.returncode}):")
        eprint("".join(cap.log), end="")
        return False

    if len(cap.traffic) > 1:
        eprint("Error: detected outbound TCP or UDP packets on a non loopback "
               f"interface or DNS queries during {test_name} tests (interface {cap.ifname}):")
        eprint("".join(cap.traffic), end="")
        return False
    return True


def run_command(command: list[str]) -> int:
    child = None

    def forward(signum, _frame):
        if child is not None and child.poll() is None:
            child.send_signal(signum)

    sigs = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
    old = {s: signal.signal(s, forward) for s in sigs}
    try:
        try:
            child = subprocess.Popen(command)
        except OSError as e:
            eprint(f"traffic_monitor.py: cannot execute {command[0]}: {e}")
            if isinstance(e, FileNotFoundError):
                return 127
            else:
                return 126
        rc = child.wait()
    finally:
        for s, h in old.items():
            signal.signal(s, h)
    if rc < 0:
        return 128 - rc # Killed by signal N -> 128+N.
    else:
        return rc


def send_udp(host: str, port: int, payload: bytes) -> None:
    """Send a single UDP packet. Errors are ignored: it is the packet on the
    wire that matters, not whether anything is listening."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.sendto(payload, (host, port))
    except OSError:
        pass


def wait_for_packets(captures: list[Capture]) -> bool:
    """Wait until at least one capture has printed a packet."""
    deadline = time.monotonic() + PACKET_TIMEOUT
    while time.monotonic() < deadline:
        if any(cap.traffic for cap in captures):
            return True
        time.sleep(0.1)
    return False


def self_test() -> int:
    """Check that deliberate DNS traffic is detected."""
    if CI_TCPDUMP_OK_TO_FAIL:
        return 0

    captures: list[Capture] = []
    detected = False
    try:
        if not start_all(captures):
            return 1
        send_udp("127.0.0.11", 53, b"aabbcc")
        detected = wait_for_packets(captures)
    finally:
        for cap in captures:
            stop_capture(cap)

    if not detected:
        eprint("Error: deliberate DNS traffic was not detected")
        for cap in captures:
            eprint(f"tcpdump log for {cap.ifname}:")
            eprint("".join(cap.log), end="")
        return 1
    return 0


def main(argv: list[str]) -> int:
    # Let `finally` clauses run when terminating midway due to a signal.
    # Without this `tcpdump` would remain running.
    def die(signum, _frame):
        raise SystemExit(128 + signum)
    signal.signal(signal.SIGINT, die)
    signal.signal(signal.SIGTERM, die)
    signal.signal(signal.SIGHUP, die)

    # traffic_monitor.py --self-test
    if argv[1:] == ["--self-test"]:
        return self_test()

    # traffic_monitor.py TEST_NAME -- COMMAND [ARGS...]
    if len(argv) < 4 or argv[2] != "--":
        eprint(__doc__)
        return 2
    test_name = argv[1]
    command = argv[3:]

    captures: list[Capture] = []
    rc = 1
    try:
        if not start_all(captures):
            return 1
        rc = run_command(command)
    finally:
        for cap in captures:
            stop_capture(cap)

    results = [analyze(cap, test_name) for cap in captures]
    if rc != 0:
        return rc
    if all(results):
        return 0
    else:
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
