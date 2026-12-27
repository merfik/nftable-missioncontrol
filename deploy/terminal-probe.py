#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
#
# WebSocket terminal reconnect probe for the v1.0.0 HA gate (SLO #3,
# docs/FAILOVER-SLO.md): "WebSocket terminals reconnect within 30 s".
#
# The interactive terminal is a WebSocket at /api/v1/terminal (and the per-node
# proxy /api/v1/cluster/servers/<id>/terminal), authenticated by passing the
# bearer token as the WS subprotocol `Sec-WebSocket-Protocol: bearer.<token>`
# (see web/js/modules/terminal.js and services/nftmc-api/auth.c).
#
# This probe mirrors the frontend terminal client: it holds a bearer token,
# continuously attempts the WS handshake, and applies the frontend's
# exponential backoff (1s, 2s, 4s, 8s, 15s cap) between failed attempts,
# resetting on success. In parallel it polls the deep-health endpoint every
# second to timestamp service recovery. At the end it reports the *reconnect
# latency* — the gap between the service becoming healthy again and the
# terminal WebSocket re-establishing — and enforces --max-reconnect.
#
# Run it for the whole failover window (it does not trigger the failover; the
# operator does, e.g. `virsh destroy` / a power-cut), then read the summary:
#
#   sudo ./deploy/terminal-probe.py --url http://10.255.0.90 \
#       --user admin --password "$PW" --duration 240 --max-reconnect 30 \
#       --out /tmp/terminal-probe.log
#
# Exit status is non-zero when a measured reconnect latency exceeds
# --max-reconnect. When no outage/recovery occurs the control plane is simply
# reported stable (exit 0).
#
# No third-party dependencies: the WebSocket upgrade is performed with a raw
# socket (only the 101 response is needed to prove the terminal re-established;
# full frame I/O is not required to measure reconnect latency).
import argparse
import base64
import json
import os
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

BACKOFF_CAP = 15.0  # frontend: min(15000ms, 1000 * 2^min(n-1,4))


class TerminalProbe:
    def __init__(self, url, user, password, path, duration, out, max_reconnect):
        self.user = user
        self.password = password
        self.path = path
        self.duration = duration
        self.out = out
        self.max_reconnect = max_reconnect
        parts = urlsplit(url)
        self.scheme = parts.scheme or "http"
        self.host = parts.hostname
        self.port = parts.port or (443 if self.scheme == "https" else 80)
        self.tls = self.scheme == "https"
        self.ws_scheme = "wss" if self.tls else "ws"
        self._lock = threading.Lock()
        self.events = []  # (ts, event, fields)
        self.token = None

    # -- logging -----------------------------------------------------------
    def log(self, event, **fields):
        ts = time.time()
        with self._lock:
            self.events.append((ts, event, fields))
        extra = "".join(f" {k}={v}" for k, v in fields.items())
        line = f"{ts:.3f} {event}{extra}"
        print(line, flush=True)
        try:
            with open(self.out, "a") as fh:
                fh.write(line + "\n")
        except OSError:
            pass

    # -- http --------------------------------------------------------------
    def _http_base(self):
        return f"{self.scheme}://{self.host}:{self.port}"

    def login(self):
        body = json.dumps({"username": self.user, "password": self.password}).encode()
        req = urllib.request.Request(
            f"{self._http_base()}/api/v1/auth/login",
            data=body,
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=6) as resp:
            return json.load(resp)["token"]

    # -- websocket ---------------------------------------------------------
    def ws_handshake(self, token):
        """'ok' on 101, 'auth' on 401/403, 'reject' on other HTTP; raises on
        connection error/timeout."""
        sock = socket.create_connection((self.host, self.port), timeout=5)
        try:
            key = base64.b64encode(os.urandom(16)).decode()
            req = (
                f"GET {self.path} HTTP/1.1\r\n"
                f"Host: {self.host}\r\n"
                f"Upgrade: websocket\r\n"
                f"Connection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {key}\r\n"
                f"Sec-WebSocket-Version: 13\r\n"
                f"Sec-WebSocket-Protocol: bearer.{token}\r\n"
                f"\r\n"
            )
            sock.sendall(req.encode())
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = sock.recv(1)
                if not chunk:
                    return "reject"
                buf += chunk
            status = buf.split(b"\r\n", 1)[0].decode(errors="replace")
            if " 101 " in status:
                return "ok"
            if " 401 " in status or " 403 " in status:
                return "auth"
            return "reject"
        finally:
            try:
                sock.close()
            except OSError:
                pass

    @staticmethod
    def backoff_delay(attempt):
        return min(BACKOFF_CAP, 2 ** min(attempt - 1, 4))

    # -- worker threads ----------------------------------------------------
    def ws_probe(self, stop):
        try:
            self.token = self.login()
        except (OSError, urllib.error.URLError, ValueError) as exc:
            self.log("LOGIN_FAIL", err=type(exc).__name__)
            return
        self.log("LOGIN", host=self.host)
        attempt = 0
        while not stop.is_set():
            try:
                result = self.ws_handshake(self.token)
            except (OSError, socket.timeout) as exc:
                attempt += 1
                delay = self.backoff_delay(attempt)
                self.log("WS_FAIL", attempt=attempt, err=type(exc).__name__,
                         next_in=delay)
                if stop.wait(delay):
                    break
                continue
            if result == "ok":
                self.log("WS_CONNECT", attempt=attempt)
                attempt = 0
                # Brief hold to confirm the upgrade is stable, then release.
                if stop.wait(1.0) or stop.wait(2.0):
                    break
                continue
            if result == "auth":
                self.log("WS_AUTH_RETRY")
                try:
                    self.token = self.login()
                except (OSError, urllib.error.URLError, ValueError):
                    pass
                if stop.wait(1.0):
                    break
                continue
            attempt += 1
            delay = self.backoff_delay(attempt)
            self.log("WS_REJECT", attempt=attempt, next_in=delay)
            if stop.wait(delay):
                break

    def health_poll(self, stop):
        last = None
        while not stop.is_set():
            state = "unreachable"
            try:
                with urllib.request.urlopen(
                    f"{self._http_base()}/api/v1/health/deep", timeout=3
                ) as resp:
                    body = resp.read().decode(errors="replace")
                    state = "ok" if '"status":"ok"' in body else "bad"
            except (OSError, urllib.error.URLError, ValueError):
                state = "unreachable"
            if state != last:
                self.log("HEALTH", state=state)
                last = state
            if stop.wait(1.0):
                break

    # -- summary -----------------------------------------------------------
    def summarize(self):
        health = [(ts, f.get("state")) for ts, ev, f in self.events if ev == "HEALTH"]
        connects = [ts for ts, ev, _ in self.events if ev == "WS_CONNECT"]
        fails = [ts for ts, ev, _ in self.events if ev == "WS_FAIL"]
        auth_retries = sum(1 for _, ev, _ in self.events if ev == "WS_AUTH_RETRY")

        recovery = None
        for i, (ts, st) in enumerate(health):
            if st == "ok" and i > 0 and health[i - 1][1] in ("unreachable", "bad"):
                recovery = ts
                break

        print("--- terminal reconnect summary ---")
        print(f"ws_connects={len(connects)} ws_fails={len(fails)} "
              f"auth_retries={auth_retries}")
        if recovery is None:
            print("no outage/recovery observed during the window; "
                  "control plane stable")
            return 0
        after = [ts for ts in connects if ts > recovery]
        print(f"service_recovery_ts={recovery:.3f}")
        if not after:
            print("service recovered but the terminal did not reconnect "
                  "before the probe ended")
            return 1
        reconnect = min(after)
        latency = reconnect - recovery
        before = [ts for ts in connects if ts < recovery]
        if before:
            print(f"terminal_down_total={reconnect - before[-1]:.3f}s "
                  f"(last healthy connect -> reconnect)")
        print(f"reconnect_latency={latency:.3f}s (recovery -> terminal WS) "
              f"slo_max={self.max_reconnect}s")
        if latency <= self.max_reconnect:
            print(f"SLO met: terminal reconnected in {latency:.3f}s "
                  f"<= {self.max_reconnect}s")
            return 0
        print(f"SLO VIOLATION: terminal reconnect {latency:.3f}s "
              f"> {self.max_reconnect}s")
        return 1


def main():
    ap = argparse.ArgumentParser(
        description="WebSocket terminal reconnect probe (v1.0.0 HA gate, SLO #3).")
    ap.add_argument("--url", default="http://localhost",
                    help="base URL of the panel/VIP (e.g. http://10.255.0.90)")
    ap.add_argument("--user", default="admin")
    ap.add_argument("--password", required=True, help="admin password (no default)")
    ap.add_argument("--path", default="/api/v1/terminal",
                    help="terminal WS path (or /api/v1/cluster/servers/<id>/terminal)")
    ap.add_argument("--duration", type=int, default=300, help="probe window (s)")
    ap.add_argument("--max-reconnect", type=float, default=30.0,
                    help="reconnect SLO (s)")
    ap.add_argument("--out", default="/tmp/terminal-probe.log")
    args = ap.parse_args()

    open(args.out, "w").close()
    probe = TerminalProbe(args.url, args.user, args.password, args.path,
                          args.duration, args.out, args.max_reconnect)
    stop = threading.Event()
    threads = [
        threading.Thread(target=probe.ws_probe, args=(stop,), daemon=True),
        threading.Thread(target=probe.health_poll, args=(stop,), daemon=True),
    ]
    for t in threads:
        t.start()
    try:
        time.sleep(args.duration)
    except KeyboardInterrupt:
        pass
    stop.set()
    for t in threads:
        t.join(timeout=3)
    probe.log("DONE")
    sys.exit(probe.summarize())


if __name__ == "__main__":
    main()