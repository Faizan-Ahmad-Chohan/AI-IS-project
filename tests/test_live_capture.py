"""Live-capture false-positive guard tests.

Field case (2026-12-19): a program retrying HTTPS to one Cloudflare address
produced 199 saved "DoS, medium" alerts, all flag S0 with scores 0.51-0.64.
These tests pin the fix: marginal scores are "suspicious" (visible, not
saved), strong scores still alert, and identical repeat alerts collapse.
"""

import sqlite3
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from live_capture import (  # noqa: E402
    AlertSuppressor,
    LiveCapturer,
    _Flow,
    classify_live,
)


def severity(score: float) -> str:
    if score >= 0.90:
        return "critical"
    if score >= 0.70:
        return "high"
    if score >= 0.40:
        return "medium"
    return "low"


class FakeModel:
    """Binary model stub returning a fixed attack score."""

    classes_ = ["attack", "normal"]

    def __init__(self, score: float) -> None:
        self.score = score

    def predict(self, frame):
        return ["attack" if self.score >= 0.5 else "normal"]

    def predict_proba(self, frame):
        return [[self.score, 1.0 - self.score]]


def make_capturer(tmp_path: Path, score: float) -> LiveCapturer:
    cap = LiveCapturer(tmp_path / "live_alerts.db", tmp_path / "model.joblib", severity)
    cap._model = FakeModel(score)
    cap._multi_missing = True
    cap._malware_missing = True
    return cap


def https_retry_flow(sport: int = 53529) -> _Flow:
    """One S0 flow like the screenshot: SYN to :443, no SYN-ACK, no data back."""
    now = time.time()
    flow = _Flow("172.19.194.221", sport, "188.114.97.6", 443, "tcp", now)
    flow.add(True, 66, syn=1, synack=0, fin=0, rst=0, urgent=0, frag=0)
    flow.last = now
    return flow


def saved_rows(cap: LiveCapturer) -> int:
    if not cap.db_path.exists():
        return 0
    conn = sqlite3.connect(str(cap.db_path))
    try:
        return conn.execute("SELECT COUNT(*) FROM live_alerts").fetchone()[0]
    except sqlite3.Error:
        return 0
    finally:
        conn.close()


def test_classify_live_thresholds():
    assert classify_live("attack", 0.51) == "suspicious"
    assert classify_live("attack", 0.64) == "suspicious"
    assert classify_live("attack", 0.70) == "attack"
    assert classify_live("attack", 0.97) == "attack"
    assert classify_live("normal", 0.20) == "normal"


def test_marginal_https_retries_are_not_saved_as_attacks(tmp_path):
    cap = make_capturer(tmp_path, score=0.61)
    for i in range(20):
        cap._score(https_retry_flow(sport=53529 + i))
    assert cap.stats["attacks"] == 0
    assert cap.stats["suspicious"] == 20
    assert saved_rows(cap) == 0
    # Still visible in the stream, labelled honestly.
    assert {r["prediction"] for r in cap.recent_flows()} == {"suspicious"}


def test_strong_attack_still_alerts_and_saves(tmp_path):
    cap = make_capturer(tmp_path, score=0.95)
    cap._score(https_retry_flow())
    assert cap.stats["attacks"] == 1
    assert saved_rows(cap) == 1


def test_identical_repeat_alerts_collapse(tmp_path):
    cap = make_capturer(tmp_path, score=0.95)
    for i in range(10):
        cap._score(https_retry_flow(sport=53529 + i))
    assert cap.stats["attacks"] == 1
    assert cap.stats["suppressed"] == 9
    assert saved_rows(cap) == 1


def test_different_targets_are_not_suppressed(tmp_path):
    cap = make_capturer(tmp_path, score=0.95)
    for i in range(5):
        flow = https_retry_flow(sport=40000 + i)
        flow.dst = f"203.0.113.{i + 1}"
        flow.dport = 22 + i
        cap._score(flow)
    assert cap.stats["attacks"] == 5
    assert saved_rows(cap) == 5


def test_normal_flow_counts_as_normal(tmp_path):
    cap = make_capturer(tmp_path, score=0.10)
    cap._score(https_retry_flow())
    assert cap.stats["normal"] == 1
    assert cap.stats["attacks"] == 0
    assert saved_rows(cap) == 0


def test_suppressor_window_expires():
    sup = AlertSuppressor(window=60.0)
    key = ("a", "b", 443, "http_443", "S0")
    assert sup.should_alert(key, now=1000.0) is True
    assert sup.should_alert(key, now=1030.0) is False
    assert sup.should_alert(key, now=1061.0) is True


def test_marginal_port_scan_still_escalates_to_attack(tmp_path):
    # Same marginal score as the HTTPS retries, but 15 different ports on
    # one host inside seconds is a scan shape, not a retrying program.
    cap = make_capturer(tmp_path, score=0.59)
    now = time.time()
    for i, port in enumerate(range(20, 35)):
        flow = _Flow("192.168.1.10", 40000 + i, "192.168.1.50", port, "tcp", now + i * 0.05)
        flow.add(True, 66, syn=1, synack=0, fin=0, rst=0, urgent=0, frag=0)
        flow.last = now + i * 0.05
        cap._score(flow)
    assert cap.stats["attacks"] >= 1
    assert saved_rows(cap) >= 1
