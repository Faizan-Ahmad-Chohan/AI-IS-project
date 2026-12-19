"""Live capture engine for the IDS desktop app.

It reads packets from one network card with Scapy, groups them into flows
(one flow = one 5-tuple), builds the 41 NSL-KDD feature columns, scores each
flow with three saved models, and stores attack flows in output/live_alerts.db.

  1. ids_binary.joblib      -> attack or normal, plus a score
  2. ids_multi_tuned.joblib -> DoS, Probe, R2L, U2R or normal, plus confidence
  3. malware_clf.joblib     -> malware or goodware hint, plus probability

Model 3 was trained on Android app markers (TUANDROMD permissions and API
calls). A live flow has no app record, so the markers are looked up in the
visible payload bytes. A marker that is not seen stays 0. Encrypted traffic
shows no markers and gets the model's low base chance.

The saved-data tabs still read output/alerts.db in read-only mode. This module
never writes to that file.

Needs two things on the laptop:
  1. the Scapy package  ->  pip install scapy
  2. the Npcap driver   ->  https://npcap.com  (free)

Scapy is imported only when capture starts, so the app works without it.
"""

from __future__ import annotations

# Imported here so that the frozen exe (PyInstaller) bundles the libraries
# the saved model needs when it is loaded.
import joblib  # noqa: F401
import pandas  # noqa: F401
import sklearn  # noqa: F401
import sklearn.ensemble  # noqa: F401
import sklearn.impute  # noqa: F401
import sklearn.linear_model  # noqa: F401
import sklearn.neighbors  # noqa: F401
import sklearn.neural_network  # noqa: F401
import sklearn.pipeline  # noqa: F401
import sklearn.preprocessing  # noqa: F401
import sklearn.svm  # noqa: F401
import sklearn.tree  # noqa: F401

import sqlite3
import threading
import time
from collections import deque
from datetime import datetime
from pathlib import Path

FEATURES = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes",
    "land", "wrong_fragment", "urgent", "hot", "num_failed_logins", "logged_in",
    "num_compromised", "root_shell", "su_attempted", "num_root", "num_file_creations",
    "num_shells", "num_access_files", "num_outbound_cmds", "is_host_login",
    "is_guest_login", "count", "srv_count", "serror_rate", "srv_serror_rate",
    "rerror_rate", "srv_rerror_rate", "same_srv_rate", "diff_srv_rate",
    "srv_diff_host_rate", "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate", "dst_host_srv_serror_rate", "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate",
]

# NSL-KDD "service" names for the ports a normal laptop sees.
PORT_SERVICE = {
    20: "ftp_data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 43: "whois",
    53: "domain", 67: "other", 68: "other", 79: "finger", 80: "http", 110: "pop_3",
    111: "sunrpc", 113: "auth", 119: "nntp", 123: "ntp_u", 137: "netbios_ns",
    138: "netbios_dgm", 139: "netbios_ssn", 143: "imap4", 161: "other", 179: "bgp",
    389: "ldap", 443: "http_443", 445: "netbios_ssn", 465: "smtp", 512: "exec",
    513: "login", 514: "shell", 515: "printer", 543: "klogin", 544: "kshell",
    554: "other", 587: "smtp", 631: "other", 636: "ldap", 993: "imap4", 995: "pop_3",
    1433: "sql_net", 1521: "sql_net", 3306: "sql_net", 3389: "other",
    5060: "other", 5222: "other", 5353: "domain_u", 5432: "sql_net",
    6000: "X11", 6667: "IRC", 8000: "http", 8080: "http", 8443: "http_443",
    8888: "http", 9000: "http",
}

SYN_ERROR_FLAGS = {"S0", "S1", "S2", "S3"}
SIMILAR_TIME = 2.0     # NSL-KDD time window for the "count" features
HOST_WINDOW = 100      # NSL-KDD uses the last 100 connections for dst_host_*
IDLE_TIMEOUT = 3.0     # a flow closes after this many quiet seconds
TICK = 0.5             # how often the reaper checks for finished flows
PAYLOAD_LIMIT = 8192  # payload bytes kept per flow for the malware marker scan
MULTI_MODEL_FILE = "ids_multi_tuned.joblib"
MALWARE_MODEL_FILE = "malware_clf.joblib"

# Live traffic is not NSL-KDD traffic. A laptop repeatedly retrying an HTTPS
# connection that never completes produces many S0 flows to one host, which
# the binary model scores as a marginal DoS (about 0.51-0.64 in the field).
# Saving every flow over the model's built-in 0.50 cut turned one retrying
# program into 199 medium-severity "attacks". Live alerts therefore need a
# stronger score: 0.70 is also where severity becomes "high". Flows between
# 0.50 and 0.70 stay visible in the stream as "suspicious" but are neither
# counted nor saved as attacks.
LIVE_ALERT_THRESHOLD = 0.70
# Identical alert flows (same endpoints, service and flag) inside this many
# seconds are one incident, not a new alert row every second.
ALERT_SUPPRESS_WINDOW = 60.0
# A marginal score is still an alert when the pattern around it is hostile:
# many different ports on one host (a scan), or many sources hitting one
# service (a flood). A retrying program hits one port on one host, so it
# stays "suspicious" instead of becoming an attack.
SCAN_WINDOW = 10.0
SCAN_MIN_PORTS = 10
FLOOD_MIN_SOURCES = 10


def classify_live(prediction: str, score: float,
                  threshold: float = LIVE_ALERT_THRESHOLD) -> str:
    """Map a raw model verdict to the live label.

    "attack"     -> strong enough to count and save as an alert
    "suspicious" -> model leaned attack, but below the live threshold
    "normal"     -> model said normal
    """
    if prediction != "attack":
        return "normal"
    return "attack" if score >= threshold else "suspicious"


class AlertSuppressor:
    """Collapse repeated identical alerts inside a short window.

    A SYN flood or a retrying program can produce the same alert flow every
    second. The first one is saved; repeats inside the window are counted
    as suppressed instead of filling live_alerts.db with copies.
    """

    def __init__(self, window: float = ALERT_SUPPRESS_WINDOW) -> None:
        self.window = window
        self._last: dict[tuple, float] = {}

    def should_alert(self, key: tuple, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        # Drop expired keys so the dict cannot grow without bound.
        expired = [k for k, t in self._last.items() if now - t >= self.window]
        for k in expired:
            del self._last[k]
        if key in self._last:
            return False
        self._last[key] = now
        return True

    def reset(self) -> None:
        self._last.clear()

INSTALL_HELP = (
    "Live capture needs two things:\n\n"
    "1. The Scapy package for Python:\n"
    "   pip install scapy\n\n"
    "2. The Npcap driver for Windows (free):\n"
    "   https://npcap.com/#download\n"
    "   During setup, tick \"Install Npcap in WinPcap API-compatible Mode\".\n\n"
    "Then close this app, right-click it and choose \"Run as administrator\",\n"
    "because Windows blocks packet capture for normal users."
)


def service_for_ports(sport: int, dport: int) -> str:
    """Pick the NSL-KDD service name from the two ports."""
    for port in (dport, sport):
        if port in PORT_SERVICE:
            return PORT_SERVICE[port]
    return "other"


def capture_ready() -> tuple[bool, str]:
    """Check Scapy and the Npcap driver. Returns (ok, message)."""
    try:
        import scapy  # noqa: F401
    except Exception:
        return False, "Scapy is not installed."
    try:
        from scapy.all import conf

        names = [n for n in conf.ifaces.values() if getattr(n, "name", "")]
    except Exception as exc:
        return False, f"Scapy cannot list the network cards: {exc}"
    if not names:
        return False, "No network card was found."
    if not getattr(conf, "use_pcap", False):
        return False, "The Npcap driver is not installed (or not in WinPcap mode)."
    return True, f"Ready. {len(names)} network card(s) found."


def list_interfaces() -> list[tuple[str, str]]:
    """Return (label, name) pairs for the interface picker."""
    out: list[tuple[str, str]] = [("Default card", "")]
    try:
        from scapy.all import get_windows_if_list

        for nic in get_windows_if_list():
            name = nic.get("name") or ""
            if not name:
                continue
            ips = nic.get("ips") or []
            ip = ips[0] if ips else "no IP"
            text = (nic.get("description") or name).strip()
            out.append((f"{text[:40]} ({ip})", name))
    except Exception:
        try:
            from scapy.all import get_if_list

            out += [(n, n) for n in get_if_list()]
        except Exception:
            pass
    return out


SCHEMA = """
CREATE TABLE IF NOT EXISTS live_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    src TEXT,
    dst TEXT,
    sport INTEGER,
    dport INTEGER,
    protocol TEXT,
    service TEXT,
    flag TEXT,
    prediction TEXT,
    score REAL,
    severity TEXT,
    duration REAL,
    src_bytes INTEGER,
    dst_bytes INTEGER,
    count INTEGER,
    srv_count INTEGER,
    dst_host_count INTEGER,
    dst_host_srv_count INTEGER,
    created_at TEXT,
    attack_type TEXT,
    type_conf REAL,
    malware TEXT,
    malware_prob REAL
)
"""

# Columns added after the first live_alerts table was created.
LIVE_EXTRA_COLUMNS = (
    ("attack_type", "TEXT"),
    ("type_conf", "REAL"),
    ("malware", "TEXT"),
    ("malware_prob", "REAL"),
)


def _migrate_live_db(conn: sqlite3.Connection) -> None:
    """Add the classification columns to an older live_alerts table."""
    have = {row[1] for row in conn.execute("PRAGMA table_info(live_alerts)")}
    for name, kind in LIVE_EXTRA_COLUMNS:
        if name not in have:
            conn.execute(f"ALTER TABLE live_alerts ADD COLUMN {name} {kind}")


def open_live_db(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(path), check_same_thread=False, timeout=5.0)
    # Wait for a lock instead of failing at once when the UI reads while we write.
    conn.execute("PRAGMA busy_timeout = 5000")
    conn.execute(SCHEMA)
    _migrate_live_db(conn)
    conn.commit()
    return conn


def ensure_live_db(path: Path) -> None:
    """Add the schema or missing columns to an existing live database."""
    path = Path(path)
    if not path.exists():
        return
    open_live_db(path).close()


def live_alerts(path: Path, limit: int = 300) -> list[sqlite3.Row]:
    """Newest live alerts first."""
    if not Path(path).exists():
        return []
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=5.0)
    conn.execute("PRAGMA busy_timeout = 5000")
    conn.row_factory = sqlite3.Row
    try:
        return conn.execute(
            "SELECT * FROM live_alerts ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    except sqlite3.Error:
        return []
    finally:
        conn.close()


def live_total(path: Path) -> int:
    if not Path(path).exists():
        return 0
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=5.0)
    conn.execute("PRAGMA busy_timeout = 5000")
    try:
        return conn.execute("SELECT COUNT(*) FROM live_alerts").fetchone()[0]
    except sqlite3.Error:
        return 0
    finally:
        conn.close()


class _Flow:
    """One connection: every packet shared by the two endpoints.

    Both directions go into one flow, so the handshake and the byte counts
    look like one NSL-KDD connection record.
    """

    __slots__ = (
        "src", "dst", "sport", "dport", "proto", "start", "last",
        "src_bytes", "dst_bytes", "packets",
        "syn", "synack", "fin", "rst", "urgent", "frag", "payload",
    )

    def __init__(self, src, sport, dst, dport, proto, now) -> None:
        self.src, self.sport = src, sport
        self.dst, self.dport = dst, dport
        self.proto = proto
        self.start = self.last = now
        self.src_bytes = self.dst_bytes = 0
        self.packets = 0
        self.syn = self.synack = self.fin = self.rst = 0
        self.urgent = self.frag = 0
        self.payload = bytearray()

    def add(self, forward: bool, size: int, syn: int, synack: int,
            fin: int, rst: int, urgent: int, frag: int,
            payload: bytes = b"") -> None:
        self.last = time.time()
        self.packets += 1
        if forward:
            self.src_bytes += size
        else:
            self.dst_bytes += size
        self.syn = max(self.syn, syn)
        self.synack = max(self.synack, synack)
        self.fin = max(self.fin, fin)
        self.rst = max(self.rst, rst)
        self.urgent = max(self.urgent, urgent)
        self.frag = max(self.frag, frag)
        if payload and len(self.payload) < PAYLOAD_LIMIT:
            room = PAYLOAD_LIMIT - len(self.payload)
            self.payload.extend(payload[:room])

    def flag(self) -> str:
        """Approximate the NSL-KDD connection flag of this flow."""
        if self.proto != "tcp":
            return "SF"
        if self.syn and not self.synack:
            return "SH" if self.fin else "S0"
        if self.synack and self.rst:
            return "RSTO"
        if self.rst and not self.synack:
            return "REJ"
        if self.syn or self.fin:
            return "SF"
        return "OTH"


class LiveCapturer:
    """Background packet capture that scores flows and stores attacks."""

    def __init__(self, db_path: Path, model_path: Path, severity_fn) -> None:
        self.db_path = Path(db_path)
        self.model_path = Path(model_path)
        self.severity_fn = severity_fn
        self.stats = {
            "packets": 0, "flows": 0, "attacks": 0, "normal": 0,
            "suspicious": 0, "suppressed": 0,
            "started": None, "error": "", "running": False,
        }
        self._suppressor = AlertSuppressor()
        self._flows: dict[tuple, _Flow] = {}
        self._history: deque = deque(maxlen=HOST_WINDOW * 4)
        self._recent: deque = deque(maxlen=200)
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._model = None
        self._multi = None
        self._malware = None
        self._malware_features: list[str] = []
        self._malware_markers: list[bytes] = []
        self._multi_missing = False
        self._malware_missing = False
        self._errors = 0
        self.multi_path = self.model_path.parent / MULTI_MODEL_FILE
        self.malware_path = self.model_path.parent / MALWARE_MODEL_FILE

    # ---------- control ----------
    def start(self, iface: str = "", bpf: str = "ip") -> tuple[bool, str]:
        if self.stats["running"]:
            return False, "Capture is already running."
        # A new stop event for each session. An old sniffer thread that is
        # still alive keeps its own event, so a new start cannot wake it up.
        stop = threading.Event()
        self._stop = stop
        self.stats.update(
            packets=0, flows=0, attacks=0, normal=0, suspicious=0,
            suppressed=0, error="", running=True,
            started=time.time(),
        )
        self._suppressor.reset()
        self._flows.clear()
        self._history.clear()
        self._recent.clear()
        self._errors = 0
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

        self._threads = [
            threading.Thread(target=self._sniff, args=(iface, bpf, stop),
                             name="live-sniff", daemon=True),
            threading.Thread(target=self._reaper, args=(stop,),
                             name="live-reaper", daemon=True),
        ]
        for t in self._threads:
            t.start()
        return True, "Capture started."

    def stop(self) -> None:
        stop = self._stop
        stop.set()
        self.stats["running"] = False
        # Wait for the reaper to score the open flows before stop returns, so
        # the table reload right after stop shows every flow. The sniffer can
        # stay blocked in the driver until a packet arrives, so give it only a
        # short wait; its own stop event is already set.
        for t in self._threads:
            if t is threading.current_thread():
                continue
            t.join(timeout=3.0 if t.name == "live-reaper" else 0.2)
        self._threads = []

    def recent_flows(self) -> list[dict]:
        with self._lock:
            return list(reversed(self._recent))

    # ---------- threads ----------
    def _sniff(self, iface: str, bpf: str, stop: threading.Event) -> None:
        try:
            from scapy.all import sniff

            sniff(
                iface=iface or None,
                filter=bpf or None,
                # Packets that arrive after stop() belong to no session.
                prn=lambda pkt: None if stop.is_set() else self._handle(pkt),
                store=False,
                stop_filter=lambda _p: stop.is_set(),
            )
        except Exception as exc:  # driver missing, no admin rights, bad card
            self.stats["error"] = str(exc) or exc.__class__.__name__
            self.stats["running"] = False

    def _reaper(self, stop: threading.Event) -> None:
        # stop.wait wakes at once on stop(), so stop() can join this thread fast.
        while not stop.wait(TICK):
            with self._lock:
                now = time.time()
                done = [k for k, f in self._flows.items() if now - f.last > IDLE_TIMEOUT]
                flows = [self._flows.pop(k) for k in done]
            for flow in flows:
                self._score(flow)
        with self._lock:
            rest = list(self._flows.values())
            self._flows.clear()
        for flow in rest:
            self._score(flow)

    # ---------- packet -> flow ----------
    def _handle(self, pkt) -> None:
        try:
            from scapy.layers.inet import ICMP, IP, TCP, UDP

            if IP not in pkt:
                return
            ip = pkt[IP]
            proto = "tcp" if TCP in pkt else "udp" if UDP in pkt else "icmp"
            layer = pkt[TCP] if TCP in pkt else pkt[UDP] if UDP in pkt else None
            sport = int(layer.sport) if layer is not None else 0
            dport = int(layer.dport) if layer is not None else 0
            size = len(pkt)
            syn = synack = fin = rst = urgent = 0
            if TCP in pkt:
                bits = int(pkt[TCP].flags)
                syn = 1 if bits & 0x02 else 0
                synack = 1 if (bits & 0x02 and bits & 0x10) else 0
                fin = 1 if bits & 0x01 else 0
                rst = 1 if bits & 0x04 else 0
                urgent = 1 if pkt[TCP].urgptr else 0
            frag = 1 if getattr(ip, "frag", 0) else 0
            if ICMP in pkt:
                sport = dport = 0

            payload = b""
            if layer is not None:
                try:
                    payload = bytes(layer.payload)
                except Exception:
                    payload = b""

            side_a = (ip.src, sport)
            side_b = (ip.dst, dport)
            key = (tuple(sorted((side_a, side_b))), proto)

            with self._lock:
                flow = self._flows.get(key)
                if flow is None:
                    flow = _Flow(ip.src, sport, ip.dst, dport, proto, time.time())
                    self._flows[key] = flow
                forward = (ip.src, sport) == (flow.src, flow.sport)
                flow.add(forward, size, syn, synack, fin, rst, urgent, frag, payload)
                self.stats["packets"] += 1
        except Exception:
            self._errors += 1

    # ---------- flow -> features -> score ----------
    def _score(self, flow: _Flow) -> None:
        with self._lock:
            self.stats["flows"] += 1
            try:
                row = self._features(flow)
            except Exception:
                self._errors += 1
                return
        if row is None:
            return
        try:
            import pandas as pd

            model = self._model
            if model is None:
                import joblib

                model = self._model = joblib.load(self.model_path)
            frame = pd.DataFrame([row])[FEATURES]
            pred = str(model.predict(frame)[0])
            classes = list(model.classes_)
            idx = classes.index("attack") if "attack" in classes else -1
            score = float(model.predict_proba(frame)[0][idx]) if idx >= 0 else 0.0
        except Exception as exc:
            self.stats["error"] = f"Scoring failed: {exc}"
            return

        attack_type, type_conf = self._classify_type(frame)
        malware, malware_prob = self._classify_malware(bytes(flow.payload))

        label = classify_live(pred, score)
        if label == "suspicious" and self._hostile_pattern(flow):
            label = "attack"
        severity = self.severity_fn(score)
        with self._lock:
            self._recent.append({
                "ts": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "src": flow.src,
                "dst": flow.dst,
                "sport": flow.sport,
                "dport": flow.dport,
                "protocol": flow.proto,
                "service": row["service"],
                "flag": row["flag"],
                "prediction": label,
                "attack_type": attack_type,
                "type_conf": round(type_conf, 4),
                "malware": malware,
                "malware_prob": round(malware_prob, 4),
                "score": round(score, 4),
                "severity": severity,
            })
        if label == "attack":
            key = (flow.src, flow.dst, flow.dport, row["service"], row["flag"])
            if self._suppressor.should_alert(key):
                self.stats["attacks"] += 1
                self._save(row, label, score, flow, attack_type, type_conf,
                           malware, malware_prob)
            else:
                self.stats["suppressed"] += 1
        elif label == "suspicious":
            self.stats["suspicious"] += 1
        else:
            self.stats["normal"] += 1

    def _hostile_pattern(self, flow: _Flow) -> bool:
        """True for scan/flood shapes around a marginal flow.

        Uses the flow history _features() just appended to: distinct
        destination ports on this host, or distinct sources hitting this
        host and port, inside SCAN_WINDOW seconds.
        """
        with self._lock:
            recent = [h for h in self._history
                      if flow.last - h["ts"] <= SCAN_WINDOW]
        same_host = [h for h in recent if h["dst"] == flow.dst]
        if len({h["dport"] for h in same_host}) >= SCAN_MIN_PORTS:
            return True
        same_service = [h for h in same_host if h["dport"] == flow.dport]
        return len({h["src"] for h in same_service}) >= FLOOD_MIN_SOURCES

    def _classify_type(self, frame) -> tuple[str, float]:
        """Five-class label (DoS, Probe, R2L, U2R, normal) for one flow."""
        if self._multi_missing:
            return "", 0.0
        try:
            if self._multi is None:
                if not self.multi_path.exists():
                    self._multi_missing = True
                    return "", 0.0
                import joblib

                self._multi = joblib.load(self.multi_path)
            proba = self._multi.predict_proba(frame)[0]
            best = int(proba.argmax())
            return str(self._multi.classes_[best]), float(proba[best])
        except Exception as exc:
            self._multi_missing = True
            self.stats["error"] = f"Multi-class scoring failed: {exc}"
            return "", 0.0

    def _classify_malware(self, payload: bytes) -> tuple[str, float]:
        """Malware hint for one flow, from the markers in its payload.

        The malware model expects 241 Android app markers (permissions and
        API calls from TUANDROMD). A flow has no app record, so a marker is
        set to 1 only when its name is found in the visible payload bytes.
        Encrypted traffic shows no markers and stays at the low base chance.
        """
        if self._malware_missing:
            return "", 0.0
        try:
            if self._malware is None:
                if not self.malware_path.exists():
                    self._malware_missing = True
                    return "", 0.0
                import joblib

                model = joblib.load(self.malware_path)
                self._malware = model
                self._malware_features = [str(c) for c in model.feature_names_in_]
                self._malware_markers = [
                    f.encode("latin-1", "ignore") for f in self._malware_features
                ]
            import pandas as pd

            vec = [1 if marker in payload else 0 for marker in self._malware_markers]
            fake = pd.DataFrame([vec], columns=self._malware_features)
            proba = self._malware.predict_proba(fake)[0]
            classes = list(self._malware.classes_)
            idx = classes.index(1) if 1 in classes else len(classes) - 1
            prob = float(proba[idx])
            return ("malware" if prob >= 0.5 else "goodware"), prob
        except Exception as exc:
            self._malware_missing = True
            self.stats["error"] = f"Malware scoring failed: {exc}"
            return "", 0.0

    def _features(self, flow: _Flow) -> dict:
        dur = max(flow.last - flow.start, 0.0)
        service = service_for_ports(flow.sport, flow.dport)
        flag = flow.flag()
        record = {"ts": flow.last, "src": flow.src, "dst": flow.dst,
                  "service": service, "flag": flag, "sport": flow.sport,
                  "dport": flow.dport}
        self._history.append(record)

        recent = [h for h in self._history if flow.last - h["ts"] <= SIMILAR_TIME]
        same_host = [h for h in recent if h["dst"] == flow.dst]
        same_srv = [h for h in recent if h["service"] == service]
        base = list(self._history)[-HOST_WINDOW:]
        host_base = [h for h in base if h["dst"] == flow.dst]

        def rate(part: int, whole: int) -> float:
            return round(part / whole, 4) if whole else 0.0

        syn_err = sum(1 for h in same_host if h["flag"] in SYN_ERROR_FLAGS)
        rej_err = sum(1 for h in same_host if h["flag"] == "REJ")
        srv_syn = sum(1 for h in same_srv if h["flag"] in SYN_ERROR_FLAGS)
        srv_rej = sum(1 for h in same_srv if h["flag"] == "REJ")
        host_srv = [h for h in host_base if h["service"] == service]
        host_srv_syn = sum(1 for h in host_srv if h["flag"] in SYN_ERROR_FLAGS)
        host_srv_rej = sum(1 for h in host_srv if h["flag"] == "REJ")
        host_srv_other = [h for h in same_srv if h["dst"] != flow.dst]

        return {
            "duration": dur,
            "protocol_type": flow.proto,
            "service": service,
            "flag": flag,
            "src_bytes": flow.src_bytes,
            "dst_bytes": flow.dst_bytes,
            "land": int(flow.src == flow.dst and flow.sport == flow.dport and flow.sport != 0),
            "wrong_fragment": min(flow.frag, 3),
            "urgent": flow.urgent,
            # The next fields live inside the payload or the host log, so a
            # laptop cannot see them. They stay at the safe value 0.
            "hot": 0, "num_failed_logins": 0, "logged_in": 0, "num_compromised": 0,
            "root_shell": 0, "su_attempted": 0, "num_root": 0, "num_file_creations": 0,
            "num_shells": 0, "num_access_files": 0, "num_outbound_cmds": 0,
            "is_host_login": 0, "is_guest_login": 0,
            "count": len(same_host),
            "srv_count": len(same_srv),
            "serror_rate": rate(syn_err, len(same_host)),
            "srv_serror_rate": rate(srv_syn, len(same_srv)),
            "rerror_rate": rate(rej_err, len(same_host)),
            "srv_rerror_rate": rate(srv_rej, len(same_srv)),
            "same_srv_rate": rate(len([h for h in same_host if h["service"] == service]), len(same_host)),
            "diff_srv_rate": rate(len([h for h in same_host if h["service"] != service]), len(same_host)),
            "srv_diff_host_rate": rate(len(host_srv_other), len(same_srv)),
            "dst_host_count": len(host_base),
            "dst_host_srv_count": len(host_srv),
            "dst_host_same_srv_rate": rate(len(host_srv), len(host_base)),
            "dst_host_diff_srv_rate": rate(len([h for h in host_base if h["service"] != service]), len(host_base)),
            "dst_host_same_src_port_rate": rate(len([h for h in host_base if h["sport"] == flow.sport]), len(host_base)),
            "dst_host_srv_diff_host_rate": rate(len([h for h in host_srv if h["src"] != flow.src]), len(host_srv)),
            "dst_host_serror_rate": rate(sum(1 for h in host_base if h["flag"] in SYN_ERROR_FLAGS), len(host_base)),
            "dst_host_srv_serror_rate": rate(host_srv_syn, len(host_srv)),
            "dst_host_rerror_rate": rate(sum(1 for h in host_base if h["flag"] == "REJ"), len(host_base)),
            "dst_host_srv_rerror_rate": rate(host_srv_rej, len(host_srv)),
        }

    def _save(self, row: dict, pred: str, score: float, flow: _Flow,
              attack_type: str = "", type_conf: float = 0.0,
              malware: str = "", malware_prob: float = 0.0) -> None:
        severity = self.severity_fn(score)
        try:
            conn = open_live_db(self.db_path)
            try:
                conn.execute(
                    "INSERT INTO live_alerts (ts, src, dst, sport, dport, protocol, service, "
                    "flag, prediction, score, severity, duration, src_bytes, dst_bytes, "
                    "count, srv_count, dst_host_count, dst_host_srv_count, created_at, "
                    "attack_type, type_conf, malware, malware_prob) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                        flow.src, flow.dst, flow.sport, flow.dport, flow.proto,
                        row["service"], row["flag"], pred, round(score, 6), severity,
                        round(row["duration"], 3), row["src_bytes"], row["dst_bytes"],
                        row["count"], row["srv_count"], row["dst_host_count"],
                        row["dst_host_srv_count"],
                        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                        attack_type, round(type_conf, 4), malware, round(malware_prob, 4),
                    ),
                )
                conn.commit()
            finally:
                conn.close()
        except Exception as exc:
            self.stats["error"] = f"Cannot write the alert: {exc}"
