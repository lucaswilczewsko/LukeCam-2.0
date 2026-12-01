#!/usr/bin/env python3
"""
LukeCam test & security audit tool.

Runs from any computer on the same network as the camera. Needs only Python 3
(standard library, nothing to install).

  python3 lukecam_test.py --host 192.168.4.1 --user admin
  python3 lukecam_test.py --host lukecam-2d68.local --user admin --full --report report.html

Groups:
  tls        TLS version/cipher, certificate fingerprint pinning, HTTP->HTTPS redirect
  headers    security headers on pages and API
  auth       unauthenticated access, bad login, cookie flags, CSRF, cross-origin, logout
  input      path traversal, oversized / malformed bodies, Host-header (DNS rebinding)
  func       status, config round-trip, snapshot, live stream, recordings, playback,
             download + AVI validation, events, storage, network, audit log
  roles      creates a temporary viewer account and checks it cannot use admin APIs (--full)
  ota        unsigned and tampered firmware must be rejected (--full)
  perf       live-view fps, download throughput, API latency
  lockout    brute-force protection (locks THIS computer out for ~1 min)  (--lockout)

Exit code 0 = no failures.
"""
import argparse, getpass, hashlib, html, http.client, json, os, random, socket, ssl, string, struct, sys, time, urllib.parse

# ----------------------------------------------------------------- output
COLOR = sys.stdout.isatty()
def c(code, s): return f"\033[{code}m{s}\033[0m" if COLOR else s
RESULTS = []

def record(group, name, status, detail=""):
    RESULTS.append({"group": group, "name": name, "status": status, "detail": str(detail)})
    tag = {"PASS": c("32", "PASS"), "FAIL": c("31;1", "FAIL"), "WARN": c("33", "WARN"), "SKIP": c("90", "SKIP"), "INFO": c("36", "INFO")}[status]
    print(f"  [{tag}] {name}" + (c("90", f"  — {detail}") if detail else ""))

def check(group, name, cond, detail="", warn=False):
    record(group, name, "PASS" if cond else ("WARN" if warn else "FAIL"), detail)
    return cond

def section(title): print("\n" + c("1", f"▶ {title}"))

# ----------------------------------------------------------------- client
class Cam:
    def __init__(self, host, port=443, pin=None, timeout=15):
        self.host, self.port, self.pin, self.timeout = host, port, pin, timeout
        self.ctx = ssl.create_default_context()
        self.ctx.check_hostname = False
        self.ctx.verify_mode = ssl.CERT_NONE   # self-signed: we pin the fingerprint instead
        self.cookie = None
        self.csrf = ""
        self.fingerprint = None

    def conn(self, timeout=None):
        cn = http.client.HTTPSConnection(self.host, self.port, context=self.ctx, timeout=timeout or self.timeout)
        cn.connect()
        der = cn.sock.getpeercert(binary_form=True)
        fp = hashlib.sha256(der).hexdigest().upper()
        self.fingerprint = ":".join(fp[i:i + 2] for i in range(0, len(fp), 2))
        if self.pin and self.pin.replace(":", "").upper() != fp:
            cn.close()
            raise ssl.SSLError(f"CERTIFICATE FINGERPRINT MISMATCH (got {self.fingerprint}) — possible man-in-the-middle")
        return cn

    def req(self, method, path, body=None, headers=None, raw=None, auth=True, csrf=True, timeout=None, stream=False):
        h = {"Host": self.host}
        if auth and self.cookie: h["Cookie"] = self.cookie
        if csrf and method != "GET" and self.csrf: h["X-CSRF-Token"] = self.csrf
        data = None
        if body is not None:
            data = json.dumps(body).encode(); h["Content-Type"] = "application/json"
        if raw is not None:
            data = raw
        h.update(headers or {})
        cn = self.conn(timeout)
        cn.request(method, path, body=data, headers=h)
        r = cn.getresponse()
        if stream:
            return r, cn
        payload = r.read()
        cn.close()
        r.body = payload
        try: r.json = json.loads(payload) if payload else None
        except ValueError: r.json = None
        return r

    def get(self, p, **kw): return self.req("GET", p, **kw)
    def post(self, p, body=None, **kw): return self.req("POST", p, body={} if body is None and "raw" not in kw else body, **kw)

    def login(self, user, pw):
        r = self.req("POST", "/api/auth/login", body={"user": user, "pass": pw}, auth=False, csrf=False)
        if r.status == 200:
            sc = r.getheader("Set-Cookie", "")
            self.cookie = sc.split(";")[0]
            self.csrf = r.json["csrf"]
            r.set_cookie = sc
        return r

def rand_pw(n=16):
    a = string.ascii_letters + string.digits
    return "Tt-" + "".join(random.SystemRandom().choice(a) for _ in range(n)) + "9"

def q(**kw): return urllib.parse.urlencode(kw)

# ----------------------------------------------------------------- tests
def t_tls(cam, a):
    section("TLS & transport")
    g = "tls"
    try:
        cn = cam.conn()
        ver, cipher = cn.sock.version(), cn.sock.cipher()[0]
        cn.close()
        check(g, "HTTPS reachable", True, f"{ver}, {cipher}")
        check(g, "TLS 1.2 or newer", ver in ("TLSv1.2", "TLSv1.3"), ver)
        check(g, "forward-secret AEAD cipher", ("ECDHE" in cipher or ver == "TLSv1.3") and ("GCM" in cipher or "CHACHA" in cipher), cipher)
        record(g, "certificate SHA-256", "INFO", cam.fingerprint)
        if a.fingerprint: check(g, "certificate matches pinned fingerprint", True)
        else: record(g, "certificate pinning", "WARN", "pass --fingerprint (from the serial console) to detect man-in-the-middle")
    except ssl.SSLError as e:
        check(g, "HTTPS reachable", False, e); return False
    except OSError as e:
        check(g, "HTTPS reachable", False, f"{e} — is this computer on the camera's network?"); return False

    for name, ver in (("TLS 1.0 rejected", ssl.TLSVersion.TLSv1), ("TLS 1.1 rejected", ssl.TLSVersion.TLSv1_1)):
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = ver; ctx.maximum_version = ver
            with socket.create_connection((cam.host, cam.port), timeout=5) as s, ctx.wrap_socket(s) as ss:
                check(g, name, False, f"server accepted {ss.version()}")
        except ssl.SSLError as e:
            if "no protocols available" in str(e) or "UNSUPPORTED_PROTOCOL" in str(e) and "alert" not in str(e):
                record(g, name, "SKIP", "this computer's OpenSSL cannot offer that version")
            else: check(g, name, True)
        except (ValueError, OSError) as e:
            record(g, name, "SKIP", str(e)[:60])

    try:
        cn = http.client.HTTPConnection(cam.host, 80, timeout=5)
        cn.request("GET", "/", headers={"Host": cam.host}); r = cn.getresponse()
        loc = r.getheader("Location", "")
        check(g, "plain HTTP redirects to HTTPS", r.status in (301, 302, 308) and loc.startswith("https://"), f"{r.status} → {loc}")
        cn.close()
        cn = http.client.HTTPConnection(cam.host, 80, timeout=5)
        cn.request("GET", "/api/status", headers={"Host": cam.host}); r = cn.getresponse()
        check(g, "no API served over plain HTTP", r.status in (301, 302, 308), r.status)
    except OSError as e:
        record(g, "HTTP port 80", "WARN", e)
    return True

def t_headers(cam, a):
    section("Security headers")
    g = "headers"
    r = cam.get("/", auth=False)
    check(g, "portal page served", r.status == 200, r.status)
    want = {
        "Content-Security-Policy": lambda v: "script-src 'self'" in v and "frame-ancestors 'none'" in v and "unsafe-inline" not in v,
        "X-Frame-Options": lambda v: v.upper() == "DENY",
        "X-Content-Type-Options": lambda v: v.lower() == "nosniff",
        "Referrer-Policy": lambda v: v == "no-referrer",
        "Strict-Transport-Security": lambda v: "max-age" in v,
    }
    for k, f in want.items():
        v = r.getheader(k, "")
        check(g, f"{k}", bool(v) and f(v), v[:70] or "missing")
    r = cam.get("/api/setup/state", auth=False)
    check(g, "API responses not cacheable", "no-store" in r.getheader("Cache-Control", ""), r.getheader("Cache-Control"))
    srv = r.getheader("Server")
    check(g, "no server banner leaks version", not srv, srv or "none", warn=True)

def t_auth(cam, a):
    section("Authentication, sessions & CSRF")
    g = "auth"
    protected = ["/api/status", "/api/config", "/api/stream", "/api/snapshot", "/api/events", "/api/rec/days",
                 "/api/users", "/api/audit", "/api/system/info", "/api/wifi/scan", "/api/storage"]
    anon = Cam(cam.host, pin=a.fingerprint)
    bad = [p for p in protected if anon.get(p, auth=False).status != 401]
    check(g, f"{len(protected)} protected endpoints require login", not bad, ", ".join(bad) or "all return 401")
    for m, p in (("POST", "/api/config"), ("POST", "/api/system/reboot"), ("POST", "/api/system/factory_reset"), ("POST", "/api/users")):
        r = anon.req(m, p, body={}, auth=False)
        check(g, f"anonymous {p} refused", r.status == 401, r.status)
    forged = Cam(cam.host, pin=a.fingerprint); forged.cookie = "__Host-lcsid=" + "a" * 64
    check(g, "forged session cookie refused", forged.get("/api/status").status == 401)

    r = anon.req("POST", "/api/auth/login", body={"user": a.user, "pass": "wrong-" + rand_pw(6)}, auth=False, csrf=False)
    check(g, "wrong password refused", r.status in (401, 429), r.status)
    r = anon.req("POST", "/api/auth/login", body={"user": "nouser_" + rand_pw(4)[:6], "pass": "x" * 12}, auth=False, csrf=False)
    check(g, "unknown user gives same error (no enumeration)", r.status in (401, 429) and (r.json or {}).get("error", "").startswith(("invalid", "too many")), (r.json or {}).get("error"))
    r = anon.req("POST", "/api/setup", body={"user": "attacker", "pass": "Aa1-" + rand_pw()}, auth=False, csrf=False)
    check(g, "setup cannot be re-run after provisioning", r.status == 409, r.status)

    r = cam.login(a.user, a.password)
    if not check(g, "administrator login", r.status == 200, (r.json or {}).get("error", "")):
        return False
    sc = r.set_cookie
    check(g, "cookie uses __Host- prefix", sc.startswith("__Host-"), sc.split("=")[0])
    for flag in ("Secure", "HttpOnly", "SameSite=Strict"):
        check(g, f"cookie flag {flag}", flag.lower() in sc.lower())
    tok = sc.split(";")[0].split("=", 1)[1]
    check(g, "session token has 256-bit entropy (64 hex)", len(tok) == 64 and all(ch in "0123456789abcdef" for ch in tok))

    r = cam.req("POST", "/api/privacy", body={"on": False}, csrf=False)
    check(g, "state change without CSRF token refused", r.status == 403, r.status)
    r = cam.req("POST", "/api/privacy", body={"on": False}, csrf=False, headers={"X-CSRF-Token": "0" * 32})
    check(g, "wrong CSRF token refused", r.status == 403, r.status)
    r = cam.req("POST", "/api/privacy", body={"on": False}, headers={"Origin": "https://evil.example"})
    check(g, "cross-origin request refused", r.status == 403, r.status)
    r = cam.post("/api/privacy", {"on": False})
    check(g, "valid CSRF token accepted", r.status == 200, r.status)

    # logout invalidates the token server-side
    tmp = Cam(cam.host, pin=a.fingerprint)
    if tmp.login(a.user, a.password).status == 200:
        old = tmp.cookie
        tmp.post("/api/auth/logout")
        t2 = Cam(cam.host, pin=a.fingerprint); t2.cookie = old
        check(g, "logout revokes the session on the server", t2.get("/api/status").status == 401)
    return True

def t_input(cam, a):
    section("Input validation & request hardening")
    g = "input"
    trav = ["/api/rec/download?" + q(day="../../..", f="x.avi"),
            "/api/rec/download?" + q(day="20250101", f="../../system/audit.log"),
            "/api/rec/download?" + q(day="20250101", f="..%2f..%2fx.avi"),
            "/api/events/snap?" + q(day="20250101", f="../../../system/audit.log"),
            "/api/events/snap?" + q(day="2025/../", f="a.jpg"),
            "/api/rec/play?" + q(day="20250101", f="/etc/passwd")]
    bad = []
    for p in trav:
        r = cam.get(p)
        if r.status not in (400, 404): bad.append(f"{p} → {r.status}")
    check(g, "path traversal attempts rejected", not bad, "; ".join(bad) or f"{len(trav)} payloads → 400/404")
    r = cam.req("POST", "/api/config", raw=b"{" + b'"a":1,' * 3000 + b'"b":1}', headers={"Content-Type": "application/json"})
    check(g, "oversized body rejected (413)", r.status == 413, r.status)
    r = cam.req("POST", "/api/config", raw=b"{not json", headers={"Content-Type": "application/json"})
    check(g, "malformed JSON rejected", r.status == 400, r.status)
    r = cam.req("POST", "/api/config", raw=b'{"quality":10}', headers={"Content-Type": "text/plain"})
    check(g, "non-JSON content type rejected", r.status == 400, r.status)
    for k, v in (("quality", 999), ("framesize", -1), ("hostname", "bad host!"), ("webhook_url", "file:///etc"), ("name", "x" * 100), ("motion_sens", "high")):
        r = cam.post("/api/config", {k: v})
        check(g, f"invalid value rejected: {k}={str(v)[:20]}", r.status == 400, (r.json or {}).get("error"))
    for host in ("evil.example", "bad.cafe", "192.168.4.1.evil.example"):
        r = cam.get("/api/status", headers={"Host": host})
        check(g, f"foreign Host header refused ({host})", r.status == 421, r.status)

def jpeg_ok(b): return len(b) > 200 and b[:2] == b"\xff\xd8" and b"\xff\xd9" in b[-64:]

def parse_avi(b):
    if b[:4] != b"RIFF" or b[8:12] != b"AVI ": return None
    usec, frames = struct.unpack_from("<I", b, 32)[0], struct.unpack_from("<I", b, 48)[0]
    w, h = struct.unpack_from("<II", b, 64)
    has_idx = b.find(b"idx1", len(b) - frames * 16 - 16) >= 0
    first = b.find(b"00dc", 220)
    ok_frame = first > 0 and b[first + 8:first + 10] == b"\xff\xd8"
    return {"frames": frames, "fps": round(1e6 / usec, 1) if usec else 0, "w": w, "h": h, "index": has_idx, "jpeg": ok_frame}

def measure_stream(cam, path, secs):
    r, cn = cam.req("GET", path, stream=True, timeout=10)
    if r.status != 200:
        cn.close(); return r.status, 0, 0
    t0, n, nbytes = time.time(), 0, 0
    try:
        while time.time() - t0 < secs:
            chunk = r.fp.read1(65536)   # raw bytes; boundaries are counted, chunk framing ignored
            if not chunk: break
            nbytes += len(chunk); n += chunk.count(b"Content-Type: image/jpeg")
    except (socket.timeout, OSError): pass
    cn.close()
    return 200, n / max(time.time() - t0, 0.001), nbytes

def t_func(cam, a):
    section("Functional checks")
    g = "func"
    r = cam.get("/api/status"); st = r.json or {}
    check(g, "status", r.status == 200, f"fw {st.get('fw')}, uptime {st.get('uptime')} s")
    camst = st.get("camera", {})
    check(g, "camera online", camst.get("ready"), f"{camst.get('sensor')} {camst.get('width')}x{camst.get('height')} @ {camst.get('fps')} fps")
    sd = st.get("storage", {})
    check(g, "memory card mounted", sd.get("ready"), f"{sd.get('free_mb')} MB free of {sd.get('total_mb')} MB" if sd.get("ready") else "not inserted", warn=True)
    check(g, "camera clock valid", st.get("time_valid"), "open the portal once or connect to internet for NTP", warn=True)
    if st.get("privacy"): record(g, "privacy mode is ON — video tests will be skipped", "WARN")

    r = cam.get("/api/config"); cfg = r.json or {}
    check(g, "read configuration", r.status == 200 and "framesize" in cfg)
    check(g, "configuration hides secrets", "sta_pass" not in cfg and "webhook_secret" not in cfg)
    if cfg:
        old = cfg.get("motion_cooldown_s", 20); new = 21 if old != 21 else 22
        r = cam.post("/api/config", {"motion_cooldown_s": new})
        ok = r.status == 200 and (r.json or {}).get("motion_cooldown_s") == new
        cam.post("/api/config", {"motion_cooldown_s": old})
        check(g, "configuration write + restore", ok)
        b0 = cfg.get("brightness", 0); pv = 1 if b0 != 1 else 0
        r = cam.post("/api/config", {"_preview": True, "brightness": pv})
        live = (cam.get("/api/config").json or {}).get("brightness")
        cam.post("/api/config", {"_preview": True, "brightness": b0})
        check(g, "live image preview applies instantly", r.status == 200 and live == pv)
        r = cam.post("/api/config", {"_preview": True, "rec_mode": 0})
        check(g, "preview limited to image settings", r.status == 400, r.status)

    if not st.get("privacy") and camst.get("ready"):
        r = cam.get("/api/snapshot")
        check(g, "snapshot is a valid JPEG", r.status == 200 and jpeg_ok(r.body), f"{len(r.body)} bytes")
        if a.save_snapshot and r.status == 200:
            open(a.save_snapshot, "wb").write(r.body); record(g, f"snapshot saved to {a.save_snapshot}", "INFO")
        s, fps, nb = measure_stream(cam, "/api/stream", 6)
        check(g, "live stream (MJPEG over HTTPS)", s == 200 and fps > 1, f"{fps:.1f} fps, {nb // 1024} KB in 6 s")
        RESULTS.append({"group": "perf", "name": "live fps", "status": "INFO", "detail": f"{fps:.1f}"})

    r = cam.get("/api/events?limit=20")
    check(g, "events list", r.status == 200 and isinstance(r.json, list), f"{len(r.json or [])} recent")
    ev = next((e for e in (r.json or []) if e.get("snap")), None)
    if ev:
        r = cam.get("/api/events/snap?" + q(day=ev["day"], f=ev["snap"]))
        check(g, "event snapshot image", r.status == 200 and jpeg_ok(r.body))

    r = cam.get("/api/rec/days"); days = r.json or []
    check(g, "recording days", r.status == 200, ", ".join(days[:5]) or "none yet")
    clip = None
    for d in days:
        lst = cam.get("/api/rec/list?" + q(day=d)).json or []
        if lst:
            clip = (d, sorted(lst, key=lambda x: x["size"])[0]); break
    if clip:
        d, cl = clip
        t0 = time.time()
        r = cam.get("/api/rec/download?" + q(day=d, f=cl["file"]), timeout=120)
        dt = time.time() - t0
        info = parse_avi(r.body) if r.status == 200 else None
        check(g, "download recording", r.status == 200 and len(r.body) == cl["size"], f"{cl['file']} {len(r.body) // 1024} KB")
        check(g, "recording is a valid indexed MJPEG AVI", bool(info and info["index"] and info["jpeg"] and info["frames"] > 0),
              info and f"{info['frames']} frames, {info['w']}x{info['h']}, {info['fps']} fps")
        RESULTS.append({"group": "perf", "name": "download KB/s", "status": "INFO", "detail": f"{len(r.body) / 1024 / max(dt, 0.001):.0f}"})
        record("perf", "download throughput", "INFO", f"{len(r.body) / 1024 / max(dt, 0.001):.0f} KB/s")
        s, fps, _ = measure_stream(cam, "/api/rec/play?" + q(day=d, f=cl["file"], speed=2), 3)
        check(g, "playback stream", s == 200 and fps > 0.5, f"{fps:.1f} fps at 2×")
    else:
        record(g, "recording download/playback", "SKIP", "no recordings yet — use Live › Record for 10 s and re-run")

    r = cam.get("/api/storage"); check(g, "storage status", r.status == 200)
    r = cam.get("/api/system/info"); si = r.json or {}
    check(g, "system info", r.status == 200, f"{si.get('chip')}, RAM {si.get('heap_internal', 0) // 1024} KB, {si.get('temp_c')} °C")
    if si.get("heap_internal_min", 99999) < 20000:
        record(g, "low internal RAM watermark", "WARN", f"min {si['heap_internal_min'] // 1024} KB")
    if si.get("tls_fingerprint"):
        check(g, "device-reported certificate matches TLS session", si["tls_fingerprint"] == cam.fingerprint)
    w = si.get("wifi", {})
    record(g, "network", "INFO", f"{'connected to ' + w.get('ssid', '') if w.get('connected') else 'not on a Wi-Fi network'}, setup hotspot {'ON' if w.get('ap_on') else 'off'}")
    r = cam.get("/api/audit"); check(g, "audit log", r.status == 200 and isinstance(r.json, list), f"{len(r.json or [])} entries")
    sec = [e for e in (r.json or []) if e.get("level") == "security"]
    record(g, "security events in audit log", "INFO", f"{len(sec)} (latest: {sec[0]['msg'] if sec else '—'})")

def t_roles(cam, a):
    section("Roles (temporary viewer account)")
    g = "roles"
    name = "qa_" + "".join(random.choice(string.ascii_lowercase) for _ in range(5))
    pw = rand_pw()
    r = cam.post("/api/users", {"action": "add", "user": name, "role": "viewer", "pass": pw, "confirm": a.password})
    if not check(g, "create viewer", r.status == 200, (r.json.get("error") if isinstance(r.json, dict) else name)): return
    try:
        v = Cam(cam.host, pin=a.fingerprint)
        r = v.login(name, pw)
        check(g, "viewer login", r.status == 200)
        check(g, "temporary password forces change", (r.json or {}).get("must_change") is True)
        r = v.get("/api/status")
        check(g, "viewer blocked until password changed", r.status == 403, r.status)
        pw2 = rand_pw()
        r = v.post("/api/auth/password", {"old": pw, "new": pw2})
        check(g, "viewer changes own password", r.status == 200, (r.json or {}).get("error", ""))
        v.login(name, pw2)
        check(g, "viewer can see status", v.get("/api/status").status == 200)
        for m, p, b in (("GET", "/api/config", None), ("POST", "/api/config", {"quality": 10}), ("GET", "/api/users", None),
                        ("POST", "/api/privacy", {"on": True}), ("POST", "/api/system/reboot", {}), ("GET", "/api/audit", None),
                        ("POST", "/api/rec/delete", {"day": "20250101", "file": "000000_1_M.avi"}), ("GET", "/api/wifi/scan", None)):
            r = v.req(m, p, body=b)
            check(g, f"viewer denied {m} {p}", r.status == 403, r.status)
    finally:
        r = cam.post("/api/users", {"action": "delete", "user": name, "confirm": a.password})
        check(g, "temporary viewer deleted", r.status == 200)

def t_ota(cam, a):
    section("Firmware update protection")
    g = "ota"
    hdr = {"Content-Type": "application/octet-stream", "X-Confirm": urllib.parse.quote(a.password)}
    junk = os.urandom(200 * 1024)
    r = cam.req("POST", "/api/system/ota", raw=junk, headers=hdr, timeout=120)
    check(g, "random data rejected", r.status == 400, (r.json or {}).get("error"))
    r = cam.req("POST", "/api/system/ota", raw=junk, headers={"Content-Type": "application/octet-stream", "X-Confirm": "wrong"}, timeout=60)
    check(g, "upload without correct password refused", r.status == 403, r.status)
    if a.firmware:
        img = bytearray(open(a.firmware, "rb").read())
        if img[-128:-120] != b"LCSIGv1\0":
            record(g, "tamper test", "SKIP", "--firmware must be a *-signed.bin"); return
        img[len(img) // 2] ^= 0xFF  # flip one byte inside the image
        r = cam.req("POST", "/api/system/ota", raw=bytes(img), headers=hdr, timeout=300)
        check(g, "tampered signed firmware rejected", r.status == 400, (r.json or {}).get("error"))
        unsigned = bytes(img[:-128])
        r = cam.req("POST", "/api/system/ota", raw=unsigned + b"\0" * 128, headers=hdr, timeout=300)
        check(g, "unsigned firmware rejected", r.status == 400, (r.json or {}).get("error"))
    else:
        record(g, "tampered/unsigned image tests", "SKIP", "pass --firmware build/lukecam-signed.bin")

def t_perf(cam, a):
    section("Performance")
    g = "perf"
    lat = []
    for _ in range(5):
        t0 = time.time(); cam.get("/api/status"); lat.append((time.time() - t0) * 1000)
    lat.sort()
    record(g, "API latency (incl. TLS handshake)", "INFO", f"median {lat[2]:.0f} ms, max {lat[-1]:.0f} ms")
    check(g, "API responds within 2 s", lat[-1] < 2000, warn=True)

def t_lockout(cam, a):
    section("Brute-force protection (this computer will be locked out ~1 min)")
    g = "lockout"
    anon = Cam(cam.host, pin=a.fingerprint)
    codes = []
    for i in range(7):
        r = anon.req("POST", "/api/auth/login", body={"user": a.user, "pass": "Wrong-pass-%d" % i}, auth=False, csrf=False)
        codes.append(r.status)
    check(g, "repeated failures trigger lockout (429)", 429 in codes, " ".join(map(str, codes)))
    r = anon.req("POST", "/api/auth/login", body={"user": a.user, "pass": a.password}, auth=False, csrf=False)
    check(g, "correct password also refused while locked", r.status == 429, f"{r.status}, Retry-After {r.getheader('Retry-After')}")

# ----------------------------------------------------------------- report
def write_report(path, a, cam):
    rows = "".join(f"<tr class='{r['status']}'><td>{html.escape(r['group'])}</td><td>{html.escape(r['name'])}</td>"
                   f"<td><b>{r['status']}</b></td><td>{html.escape(r['detail'])}</td></tr>" for r in RESULTS if r["name"] not in ("live fps", "download KB/s"))
    cnt = {s: sum(1 for r in RESULTS if r["status"] == s) for s in ("PASS", "FAIL", "WARN", "SKIP")}
    doc = f"""<!doctype html><meta charset=utf-8><title>LukeCam test report</title>
<style>body{{font:14px -apple-system,Segoe UI,sans-serif;margin:32px;color:#111}}table{{border-collapse:collapse;width:100%}}
td,th{{padding:6px 8px;border-bottom:1px solid #ddd;text-align:left}}.FAIL{{background:#fde2e4}}.WARN{{background:#fff4d6}}.SKIP{{color:#888}}
.s span{{display:inline-block;margin-right:16px;font-weight:700}}</style>
<h1>LukeCam test report</h1><p>Camera <b>{html.escape(a.host)}</b> · {time.strftime('%Y-%m-%d %H:%M:%S')} · certificate {html.escape(cam.fingerprint or '?')}</p>
<p class=s><span style=color:#16a34a>PASS {cnt['PASS']}</span><span style=color:#dc2626>FAIL {cnt['FAIL']}</span><span style=color:#ca8a04>WARN {cnt['WARN']}</span><span>SKIP {cnt['SKIP']}</span></p>
<table><tr><th>Group</th><th>Test</th><th>Result</th><th>Detail</th></tr>{rows}</table>"""
    open(path, "w").write(doc)

def main():
    ap = argparse.ArgumentParser(description="LukeCam test & security audit", formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("--host", default=os.environ.get("LUKECAM_HOST", "192.168.4.1"), help="camera IP or name (default 192.168.4.1 = setup hotspot)")
    ap.add_argument("--user", default=os.environ.get("LUKECAM_USER", "admin"))
    ap.add_argument("--password", default=os.environ.get("LUKECAM_PASSWORD"), help="omit to be prompted (recommended)")
    ap.add_argument("--fingerprint", help="expected certificate SHA-256 (AA:BB:...) from the serial console")
    ap.add_argument("--full", action="store_true", help="also run role and firmware-rejection tests")
    ap.add_argument("--lockout", action="store_true", help="also test brute-force lockout (locks this computer out ~1 min)")
    ap.add_argument("--firmware", help="signed firmware .bin for the tamper test")
    ap.add_argument("--only", help="comma list of groups: tls,headers,auth,input,func,roles,ota,perf,lockout")
    ap.add_argument("--report", help="write an HTML report to this file")
    ap.add_argument("--json", help="write raw results as JSON")
    ap.add_argument("--save-snapshot", help="save a snapshot JPEG to this file")
    a = ap.parse_args()
    if not a.password: a.password = getpass.getpass(f"Password for {a.user}@{a.host}: ")

    print(c("1", f"LukeCam test tool — target https://{a.host}"))
    cam = Cam(a.host, pin=a.fingerprint)
    groups = a.only.split(",") if a.only else ["tls", "headers", "auth", "input", "func", "perf"] + (["roles", "ota"] if a.full else []) + (["lockout"] if a.lockout else [])
    fns = {"tls": t_tls, "headers": t_headers, "auth": t_auth, "input": t_input, "func": t_func, "roles": t_roles, "ota": t_ota, "perf": t_perf, "lockout": t_lockout}
    t0 = time.time()
    try:
        if "tls" in groups and t_tls(cam, a) is False:
            raise SystemExit(2)
        if any(x in groups for x in ("auth", "input", "func", "roles", "ota", "perf")) and "auth" not in groups:
            if cam.login(a.user, a.password).status != 200: print(c("31", "Login failed")); raise SystemExit(2)
        for gname in groups:
            if gname == "tls": continue
            if gname == "lockout": continue
            if fns[gname](cam, a) is False and gname == "auth": break
        if "lockout" in groups: t_lockout(cam, a)
    except KeyboardInterrupt:
        print("\ninterrupted")
    except ssl.SSLError as e:
        record("tls", "TLS error", "FAIL", e)
    finally:
        if cam.cookie:
            try: cam.post("/api/auth/logout")
            except Exception: pass

    cnt = {s: sum(1 for r in RESULTS if r["status"] == s) for s in ("PASS", "FAIL", "WARN", "SKIP")}
    print("\n" + c("1", "Summary: ") + c("32", f"{cnt['PASS']} passed  ") + c("31;1", f"{cnt['FAIL']} failed  ") +
          c("33", f"{cnt['WARN']} warnings  ") + f"{cnt['SKIP']} skipped  ({time.time() - t0:.0f} s)")
    for r in RESULTS:
        if r["status"] == "FAIL": print(c("31", f"  ✗ [{r['group']}] {r['name']}: {r['detail']}"))
    if a.report: write_report(a.report, a, cam); print(f"HTML report: {os.path.abspath(a.report)}")
    if a.json: json.dump(RESULTS, open(a.json, "w"), indent=1)
    sys.exit(1 if cnt["FAIL"] else 0)

if __name__ == "__main__":
    main()
