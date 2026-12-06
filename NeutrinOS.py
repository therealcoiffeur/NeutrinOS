#!/usr/bin/env python3
"""Session manager handler for muon.dylib connect-backs.

All traffic is TLS (HTTPS/WSS). There is no authentication as any agent is free
to connect and any caller can use the HTTP API.

Usage: python3 NeutrinOS.py [--host HOST] [--port PORT] [--cert CERT] [--key KEY] [-v]

PORT/CERT_PEM/KEY_PEM env vars set the defaults (PORT=1337).

Operator console (when stdin is a TTY):
  list | send <id> code='<base64>' | results <id> | history | help | quit
"""
import argparse
import base64
import hashlib
import json
import logging
import os
import re
import signal
import ssl
import struct
import subprocess
import sys
import threading
import time
import uuid
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

SERVER_VER = "1.0"
MAX_BODY_BYTES = 65536        # request bodies are capped at 64 KiB
MAX_CMD_BYTES = 65536         # queued JS source is capped by the body limit
MAX_QUEUE_PER_SESSION = 16    # queued commands per session
MAX_RESULTS_PER_SESSION = 100
MAX_RECENT_RIDS = 128         # per-session rid dedup window
MAX_CONNS = 128               # concurrent handler connections
MAX_SESSIONS = 1024           # registry cap: refuse new sessions beyond this
MAX_WS_FRAME_BYTES = 1048576  # websocket frames larger than 1 MiB are fatal
ONLINE_AFTER_S = 30           # a session is "online" if seen within this window
PURGE_AFTER_S = 3600          # forget sessions not seen for this long
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

log = logging.getLogger("server")

SESSIONS = {}
SESSION_INDEX = {}   # (ip, pid) -> session id; keeps beacon lookups O(1)
LOCK = threading.Lock()
STOP = threading.Event()

# Operator-facing events, printed the moment they arrive. In console mode a
# printer thread drains them and redraws the readline prompt plus any line
# in progress, so events show up live without garbling the display. The
# condition's lock is only ever taken inside LOCK (never the reverse), so
# the notify() call from lock-holding session code cannot deadlock. Bounded:
# if nobody drains, the oldest event is dropped.
EVENTS = deque(maxlen=1024)
EVENTS_COND = threading.Condition()
# Console state shared with the printer thread: "active" once the event
# printer owns event output, "at_prompt" while input() is blocking on the
# readline line, "readline" for redrawing the half-typed buffer.
CONSOLE = {"active": False, "at_prompt": False, "readline": None}


def notify(msg):
    if CONSOLE["active"]:
        with EVENTS_COND:
            EVENTS.append(msg)
            EVENTS_COND.notify_all()
    else:
        # non-interactive: nobody drains the queue, so log it instead
        log.info("%s", msg)


def _console_print(msg):
    """Print an operator event immediately, without garbling the console.

    Clear the line the cursor is on, put the event there, then redraw the
    prompt and whatever the operator had typed so far (readline still holds
    that buffer; the redraw puts the cursor back where it was)."""
    at_prompt = CONSOLE["at_prompt"]
    buf = ""
    if at_prompt and CONSOLE["readline"] is not None:
        try:
            buf = CONSOLE["readline"].get_line_buffer()
        except Exception:
            buf = ""
    redraw = _console_prompt() + buf if at_prompt else ""
    sys.stdout.write("\r\x1b[K  [%s] %s\n%s"
                    % (time.strftime("%H:%M:%S"), msg, redraw))
    sys.stdout.flush()


def event_printer():
    """Console-mode thread: print events as they arrive (woken by notify())."""
    while not STOP.is_set():
        with EVENTS_COND:
            while not EVENTS and not STOP.is_set():
                EVENTS_COND.wait(timeout=0.5)
            out = list(EVENTS)
            EVENTS.clear()
        for msg in out:
            _console_print(msg)


class RegistryFull(Exception):
    """Session table is at MAX_SESSIONS; refusing new registrations."""


# ---------------------------------------------------------------- cert

_PEM_BLOCK = re.compile(r"-----BEGIN [^-]+-----.*?-----END [^-]+-----\s*",
                        re.S)


def _split_pem(text):
    cert = "".join(b for b in _PEM_BLOCK.findall(text) if "BEGIN CERTIFICATE" in b)
    key = "".join(b for b in _PEM_BLOCK.findall(text) if "PRIVATE KEY" in b)
    return cert, key


def gen_cert_pem():
    """Generate a self-signed certificate entirely in memory (no files).

    Returns (cert_pem, key_pem)."""
    gen = subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048",
         "-days", "3650", "-nodes", "-subj", "/CN=localhost",
         "-keyout", "/dev/stdout", "-out", "/dev/stdout"],
        capture_output=True, check=True)
    cert, key = _split_pem(gen.stdout.decode())
    if not cert or not key:
        raise RuntimeError("openssl produced no PEM material")
    return cert, key


def resolve_certs(args):
    """(cert_pem, key_pem) from --cert/--key paths (read-only, operator
    provided), then CERT_PEM/KEY_PEM env, else a fresh in-memory pair."""
    if args.cert and args.key:
        with open(args.cert) as f:
            cert, k2 = _split_pem(f.read())
        with open(args.key) as f:
            c2, key = _split_pem(f.read())
        cert = cert or c2
        key = key or k2
        if cert and key:
            return cert, key
        raise SystemExit("cert/key paths did not contain PEM material")
    env_cert = os.environ.get("CERT_PEM", "")
    env_key = os.environ.get("KEY_PEM", "")
    if env_cert and env_key:
        cert, key = _split_pem(env_cert)
        c2, key2 = _split_pem(env_key)
        cert, key = (cert or c2), (key or key2)
        if cert and key:
            return cert, key
        raise SystemExit("CERT_PEM/KEY_PEM did not contain PEM material")
    cert, key = gen_cert_pem()
    log.info("generated ephemeral in-memory certificate (no disk writes)")
    return cert, key


def tls_context(cert_pem, key_pem):
    """TLS context fed through anonymous pipes: no cert/key files exist.

    Python's ssl module only loads a chain from paths, so the PEMs are
    written into pipes and referenced as /dev/fd/<rfd>. OpenSSL reads each
    file exactly once, sequentially, so a pipe works."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    except AttributeError:
        pass
    cr, cw = os.pipe()
    kr, kw = os.pipe()
    try:
        for w, data in ((cw, cert_pem), (kw, key_pem)):
            os.write(w, data.encode())
            os.close(w)
        ctx.load_cert_chain("/dev/fd/%d" % cr, "/dev/fd/%d" % kr)
    finally:
        for fd in (cr, kr):
            try:
                os.close(fd)
            except OSError:
                pass
    return ctx


# ------------------------------------------------------------------- state

def new_session(sid, ip, host, pid, ver):
    return {
        "id": sid,
        "ip": ip,
        "host": host,
        "pid": pid,
        "ver": ver,
        "busy": False,
        "first_seen": time.time(),
        "last_seen": time.time(),
        "cmds": [],        # queued: [{id, b64}]
        "inflight": None,  # sent, awaiting result: {id, b64}
        "results": [],     # [{rid, cid, cmd, ok, output, ts}]
        "recent_rids": [],  # dedup window
    }


def _required_text(data, key, max_len, what):
    """Non-empty text field. Integers are stringified: the dylib serializes
    the pid as a JSON number."""
    v = data.get(key)
    if isinstance(v, bool):
        raise ValueError("%s needs a non-empty string %s" % (what, key))
    if isinstance(v, int):
        v = str(v)
    if not isinstance(v, str) or not v.strip():
        raise ValueError("%s needs a non-empty string %s" % (what, key))
    return v[:max_len]


def _derived_session_id(ip, host, pid, salt=0):
    """Deterministic session id from the agent tuple, so a reconnecting
    agent keeps the same id across handler restarts (state is still in
    memory only - only the id is stable). salt disambiguates the
    astronomically rare 8-hex collision between different tuples."""
    key = "%s|%s|%s%s" % (ip, host, pid, "|%d" % salt if salt else "")
    return hashlib.sha256(key.encode()).hexdigest()[:8]


def beacon_step(ip, data):
    """One locked step per beacon: register/refresh the session and pick
    the next command (the in-flight one again, else the queue head - the
    command stays in flight until its result arrives, giving at-least-once
    delivery). Returns (session dict, cmd or None).

    The session id is derived from (ip, host, pid), so it survives handler
    restarts. Raises ValueError on malformed beacon fields, RegistryFull
    when the session table is at its cap (refuse new registrations rather
    than let an unauthenticated caller exhaust memory)."""
    host = _required_text(data, "host", 128, "beacon")
    pid = _required_text(data, "pid", 32, "beacon")
    ver = str(data.get("ver", "?"))[:16] or "?"
    busy = bool(data.get("busy"))
    with LOCK:
        key = (ip, pid)
        sid = SESSION_INDEX.get(key)
        if sid is not None:
            s = SESSIONS[sid]
            s["host"], s["ver"], s["busy"] = host, ver, busy
            s["last_seen"] = time.time()
        else:
            if len(SESSIONS) >= MAX_SESSIONS:
                raise RegistryFull()
            sid = _derived_session_id(ip, host, pid)
            salt = 0
            while sid in SESSIONS:
                salt += 1
                sid = _derived_session_id(ip, host, pid, salt)
            s = new_session(sid, ip, host, pid, ver)
            SESSIONS[s["id"]] = s
            SESSION_INDEX[key] = s["id"]
            log.debug("new session %s from %s (pid %s, ver %s)",
                      s["id"], host, pid, ver)
            notify("new session %s from %s (pid %s, ver %s)"
                   % (s["id"], host, pid, ver))
        if s["inflight"] is None and s["cmds"]:
            s["inflight"] = s["cmds"].pop(0)
        cmd = ({"id": s["inflight"]["id"], "src_b64": s["inflight"]["b64"]}
               if s["inflight"] else None)
        return s, cmd


_CODE_SPEC_RE = re.compile(
    r"""^code=(?P<q>['\"])(?P<b64>[A-Za-z0-9+/]+={0,2})(?P=q)$""")


def parse_code_spec(spec):
    """Strict command intake format: code='<base64>' or code="<base64>".
    Returns (decoded JXA source, padded base64), or (None, None) when the
    format is wrong. The encoded form is returned as-is so the caller does
    not have to re-encode after validating the decode."""
    if not isinstance(spec, str):
        return None, None
    m = _CODE_SPEC_RE.match(spec.strip())
    if not m:
        return None, None
    b64 = m.group("b64")
    b64 += "=" * (-len(b64) % 4)  # tolerate missing padding
    try:
        plain = base64.b64decode(b64, validate=True).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None, None
    return plain, b64


def queue_cmd(sid, spec):
    """Queue JS source for the session; stored base64-encoded.

    The only accepted intake format is code='<base64>' or code="<base64>"
    (single or double quotes). Decoded here for validation; the queue and
    the beacon carry the encoded form, so no layer between operator and
    JXA evaluator can mangle quoting, newlines or unicode."""
    plain, src_b64 = parse_code_spec(spec)
    if plain is None or not plain.strip() or len(plain.encode()) > MAX_CMD_BYTES:
        return "bad code spec"
    with LOCK:
        s = SESSIONS.get(sid)
        if s is None:
            return "no session"
        if len(s["cmds"]) >= MAX_QUEUE_PER_SESSION:
            return "queue full"
        s["cmds"].append({"id": uuid.uuid4().hex, "b64": src_b64})
        return None


def add_result(data):
    """Idempotently store a result; ack the in-flight command when cid matches.

    Raises ValueError when mandatory fields are missing."""
    sid = _required_text(data, "session", 64, "result")
    rid = _required_text(data, "rid", 64, "result")
    cid = _required_text(data, "cid", 64, "result")
    with LOCK:
        s = SESSIONS.get(sid)
        if s is None:
            return None
        if rid and rid in s["recent_rids"]:
            return s  # duplicate delivery: already stored
        s["results"].append({
            "rid": rid,
            "cid": cid,
            "cmd": str(data.get("cmd", ""))[:256],
            "ok": bool(data.get("ok")),
            "output": str(data.get("output", ""))[:1024],
            "ts": time.time(),
        })
        if len(s["results"]) > MAX_RESULTS_PER_SESSION:
            s["results"] = s["results"][-MAX_RESULTS_PER_SESSION:]
        if rid:
            s["recent_rids"].append(rid)
            if len(s["recent_rids"]) > MAX_RECENT_RIDS:
                s["recent_rids"] = s["recent_rids"][-MAX_RECENT_RIDS:]
        if s["inflight"] and cid and s["inflight"].get("id") == cid:
            s["inflight"] = None
        return s


def public_session(s):
    d = dict(s)
    d["status"] = "online" if time.time() - s["last_seen"] < ONLINE_AFTER_S else "offline"
    d["cmds"] = [{"id": c["id"], "b64": c["b64"]} for c in s["cmds"]]
    d["inflight"] = ({"id": s["inflight"]["id"], "b64": s["inflight"]["b64"]}
                     if s["inflight"] else None)
    d.pop("recent_rids", None)
    return d


# ------------------------------------------------------------- websockets

def recvn(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            return None
        data += chunk
    return data


def recv_frame(sock):
    hdr = recvn(sock, 2)
    if hdr is None:
        return None
    opcode = hdr[0] & 0x0F
    length = hdr[1] & 0x7F
    if length == 126:
        ext = recvn(sock, 2)
        if ext is None:
            return None
        length = struct.unpack(">H", ext)[0]
    elif length == 127:
        ext = recvn(sock, 8)
        if ext is None:
            return None
        length = struct.unpack(">Q", ext)[0]
    if length > MAX_WS_FRAME_BYTES:
        return None  # oversize frame: treat like a broken connection
    mask = recvn(sock, 4) if hdr[1] & 0x80 else None
    if mask is None and hdr[1] & 0x80:
        return None
    payload = recvn(sock, length) if length else b""
    if payload is None:
        return None
    if mask:
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return opcode, payload


def send_frame(sock, opcode, payload):
    n = len(payload)
    if n < 126:
        hdr = bytes([0x80 | opcode, n])
    elif n < 65536:
        hdr = bytes([0x80 | opcode, 126]) + struct.pack(">H", n)
    else:
        hdr = bytes([0x80 | opcode, 127]) + struct.pack(">Q", n)
    sock.sendall(hdr + payload)


# ---------------------------------------------------------------- handler

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "muon-handler/1.0"
    timeout = 30  # drop idle keep-alive connections

    def log_message(self, fmt, *args):
        log.debug("%s - %s", self.address_string(), fmt % args)

    def reply(self, code, obj):
        body = obj if isinstance(obj, bytes) else json.dumps(obj, separators=(",", ":")).encode()
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except OSError:
            pass

    def read_body(self):
        try:
            n = int(self.headers.get("Content-Length", 0))
        except ValueError:
            return None
        if n < 0 or n > MAX_BODY_BYTES:
            return None
        return self.rfile.read(n) if n else b""

    def parse_json(self, body):
        try:
            data = json.loads(body or b"{}")
        except ValueError:
            return None
        return data if isinstance(data, dict) else None

    def do_GET(self):
        try:
            self._do_GET()
        except BrokenPipeError:
            pass
        except Exception:
            log.exception("GET %s failed", self.path)
            self.reply(500, {"error": "internal error"})

    def _do_GET(self):
        path = urlparse(self.path).path
        if self.headers.get("Upgrade", "").lower() == "websocket":
            self.handle_websocket()
        elif path == "/ping":
            self.reply(200, b"pong")
        elif path == "/sessions":
            with LOCK:
                self.reply(200, [public_session(s) for s in SESSIONS.values()])
        elif path.startswith("/session/"):
            sid = path.split("/")[2]
            with LOCK:
                s = SESSIONS.get(sid)
                self.reply(200 if s else 404,
                           public_session(s) if s else {"error": "no such session"})
        else:
            self.reply(404, {"error": "not found"})

    def do_POST(self):
        try:
            self._do_POST()
        except BrokenPipeError:
            pass
        except Exception:
            log.exception("POST %s failed", self.path)
            self.reply(500, {"error": "internal error"})

    def _do_POST(self):
        path = urlparse(self.path).path
        body = self.read_body()
        if body is None:
            self.reply(400, {"error": "bad Content-Length"})
            return
        data = self.parse_json(body)
        if data is None:
            self.reply(400, {"error": "bad json"})
            return
        if path == "/beacon":
            try:
                s, cmd = beacon_step(self.client_address[0], data)
            except ValueError as e:
                self.reply(400, {"error": str(e)})
                return
            except RegistryFull:
                log.warning("beacon from %s refused: session table full",
                            self.client_address[0])
                notify("session table full: beacon from %s refused"
                       % self.client_address[0])
                self.reply(503, {"error": "session table full"})
                return
            self.reply(200, {"session": s["id"], "ver": SERVER_VER, "cmd": cmd})
        elif path == "/result":
            try:
                s = add_result(data)
            except ValueError as e:
                self.reply(400, {"error": str(e)})
                return
            if s is None:
                self.reply(404, {"error": "no such session"})
            else:
                self.reply(200, {"ok": True})
        elif path.startswith("/session/") and path.endswith("/cmd"):
            sid = path.split("/")[2]
            err = queue_cmd(sid, data.get("code"))
            if err is None:
                self.reply(200, {"queued": True})
            elif err == "queue full":
                self.reply(409, {"error": err})
            elif err == "bad code spec":
                self.reply(400, {"error": err})
            else:
                self.reply(404, {"error": "no such session"})
        else:
            self.reply(404, {"error": "not found"})

    def handle_websocket(self):
        key = self.headers.get("Sec-WebSocket-Key")
        if not key:
            self.reply(400, {"error": "missing Sec-WebSocket-Key"})
            return
        accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
        self.send_response(101, "Switching Protocols")
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept)
        self.end_headers()
        self.close_connection = True
        sock = self.connection
        sock.settimeout(60)
        try:
            while True:
                frame = recv_frame(sock)
                if frame is None:
                    break
                opcode, payload = frame
                if opcode == 0x8:      # close
                    send_frame(sock, 0x8, b"")
                    break
                if opcode == 0x9:      # ping -> pong
                    send_frame(sock, 0xA, payload)
                elif opcode == 0x1:    # text -> echo
                    send_frame(sock, 0x1, payload)
        except OSError:
            pass


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def __init__(self, addr, handler_cls):
        self._active = 0
        self._active_lock = threading.Lock()
        super().__init__(addr, handler_cls)

    def process_request(self, request, client_address):
        with self._active_lock:
            if self._active >= MAX_CONNS:
                try:
                    request.close()
                except OSError:
                    pass
                log.warning("connection from %s refused: too many connections",
                            client_address[0])
                return
            self._active += 1
        super().process_request(request, client_address)

    def finish_request(self, request, client_address):
        try:
            super().finish_request(request, client_address)
        finally:
            with self._active_lock:
                self._active -= 1

    def handle_error(self, request, client_address):
        # most "errors" here are non-TLS clients hitting the TLS port or
        # dropped connections; one line instead of a traceback
        exc = sys.exc_info()[1]
        if isinstance(exc, (ssl.SSLError, ConnectionError, BrokenPipeError)):
            log.debug("connection with %s ended: %s", client_address[0],
                      type(exc).__name__)
        else:
            log.warning("connection with %s failed: %s: %s",
                        client_address[0], type(exc).__name__, exc)


def sweeper():
    while not STOP.wait(30):
        with LOCK:
            now = time.time()
            stale = [k for k, s in SESSIONS.items()
                     if now - s["last_seen"] > PURGE_AFTER_S]
            for k in stale:
                del SESSION_INDEX[(SESSIONS[k]["ip"], SESSIONS[k]["pid"])]
                del SESSIONS[k]
                log.debug("purging stale session %s", k)
                notify("purged stale session %s" % k)


def _setup_readline():
    """TAB completion, Ctrl-A/E line editing, arrow-key command recall.

    Like the 9bites console: no readline history file is created; the
    history stays in memory for the life of the process."""
    try:
        import readline
    except ImportError:
        return None
    if "libedit" in (readline.__doc__ or ""):
        # macOS editline shim: different bind syntax than GNU readline
        readline.parse_and_bind("bind ^I rl_complete")
    else:
        readline.parse_and_bind("tab: complete")
    readline.set_completer_delims(" \t\n")
    cache = {"key": None, "cands": []}

    def completer(text, state):
        line = readline.get_line_buffer()
        key = (line, text)
        if state == 0 or key != cache["key"]:
            cache["key"] = key
            stripped = line.lstrip()
            if stripped.startswith(("send ", "results ")):
                with LOCK:
                    ids = sorted(SESSIONS)
                cache["cands"] = [i for i in ids if i.startswith(text)]
            else:
                cmds = ["help", "history", "list", "quit", "results", "send"]
                cache["cands"] = [c for c in cmds if c.startswith(text)]
        cands = cache["cands"]
        return cands[state] if state < len(cands) else None

    readline.set_completer(completer)
    return readline


def _console_prompt():
    return "NeutrinOS> "


def cli():
    readline = _setup_readline()
    CONSOLE["readline"] = readline
    prompt = _console_prompt()
    print("handler console: list | send <id> code='<base64>' | results <id> | history | help | quit")
    while not STOP.is_set():
        # operator events (new sessions, purges) are printed live by the
        # event_printer thread, with the prompt and half-typed line redrawn
        try:
            CONSOLE["at_prompt"] = True
            line = input(prompt)
        except (EOFError, KeyboardInterrupt):
            break
        finally:
            CONSOLE["at_prompt"] = False
        parts = line.split()
        if not parts:
            continue
        if parts[0] == "list":
            with LOCK:
                for s in SESSIONS.values():
                    p = public_session(s)
                    age = int(time.time() - s["last_seen"])
                    print("  %s  %-7s %-6s %s@%s (pid %s, ver %s), last seen %ds ago"
                          % (p["id"], p["status"], "busy" if p["busy"] else "free",
                             p["host"], p["ip"], p["pid"], p["ver"], age))
        elif parts[0] == "send":
            if len(parts) < 3:
                print("  usage: send <id> code='<base64>'")
            else:
                err = queue_cmd(parts[1], line.split(None, 2)[2])
                print("  queued" if err is None else "  rejected (%s)" % err)
        elif parts[0] == "results":
            if len(parts) != 2:
                print("  usage: results <id>")
            else:
                with LOCK:
                    s = SESSIONS.get(parts[1])
                    if s:
                        for r in s["results"]:
                            print("  id=%s ok=%s output=%s"
                                  % (r["cid"], r["ok"], r["output"]))
                    else:
                        print("  no such session")
        elif parts[0] == "history":
            if readline is None:
                print("  readline unavailable: no history")
            else:
                n = readline.get_current_history_length()
                for i in range(1, n + 1):
                    print("  %4d  %s" % (i, readline.get_history_item(i)))
        elif parts[0] == "help":
            print("  list | send <id> code='<base64>' | results <id> | history | quit")
        elif parts[0] == "quit":
            break
        else:
            print("  unknown command: %s (try 'help')" % parts[0])


def build_server(host, port, cert_pem, key_pem):
    """Programmatic entry point (used by main())."""
    srv = Server((host, port), Handler)
    srv.socket = tls_context(cert_pem, key_pem).wrap_socket(srv.socket, server_side=True)
    return srv


def main():
    parser = argparse.ArgumentParser(description="muon.dylib session handler")
    parser.add_argument("--host", default="127.0.0.1",
                        help="bind address (default: 127.0.0.1, localhost only)")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "1337")))
    parser.add_argument("--cert", default=None,
                        help="certificate PEM path (read-only; default: in-memory)")
    parser.add_argument("--key", default=None,
                        help="private key PEM path (read-only; default: in-memory)")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="log every HTTP/WebSocket request (default: only events)")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("port out of range")

    if args.verbose:
        level = logging.DEBUG
    else:
        level = logging.INFO
    logging.basicConfig(level=level,
                        format="%(asctime)s %(levelname)s %(message)s")
    signal.signal(signal.SIGTERM, lambda *_: STOP.set())
    if not sys.stdin.isatty():
        # non-interactive: a flag is the only way to notice Ctrl-C.
        # In a TTY the default handler stays, so Ctrl-C at the console
        # prompt raises KeyboardInterrupt and leaves cleanly.
        signal.signal(signal.SIGINT, lambda *_: STOP.set())

    try:
        cert_pem, key_pem = resolve_certs(args)
    except FileNotFoundError:
        log.error("openssl not found in PATH; it is required to generate the "
                  "in-memory certificate (or supply --cert/--key)")
        sys.exit(1)
    except (subprocess.CalledProcessError, RuntimeError) as e:
        log.error("certificate generation failed: %s", e)
        sys.exit(1)

    try:
        srv = build_server(args.host, args.port, cert_pem, key_pem)
    except OSError as e:
        log.error("cannot bind %s:%d: %s", args.host, args.port, e)
        sys.exit(1)

    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.5}, daemon=True).start()
    threading.Thread(target=sweeper, daemon=True).start()
    log.info("handler v%s listening on https+wss://%s:%d", SERVER_VER, args.host, args.port)

    if sys.stdin.isatty():
        if not args.verbose:
            # console mode: routine log lines would collide with the
            # readline prompt; operator events go through the console
            # instead (startup lines above are already out)
            log.setLevel(logging.ERROR)
        CONSOLE["active"] = True
        threading.Thread(target=event_printer, daemon=True).start()
        try:
            cli()
        except KeyboardInterrupt:
            pass
    else:
        STOP.wait()

    STOP.set()
    srv.shutdown()
    log.info("handler stopped")


if __name__ == "__main__":
    main()
