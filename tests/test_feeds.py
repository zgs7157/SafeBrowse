# -*- coding: utf-8 -*-
"""
免费情报源（feeds）测试，不联网
  1. 各种列表格式的行解析
  2. 从本地假服务器下载 -> 合并 -> 写快照文件
  3. 检测器加载后按名单拦截，父域匹配正确
  4. 部分源失败 / 全部失败的处理
"""
import os
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from browser import settings                # noqa: E402
from shield import feeds                    # noqa: E402
from shield.detector import ThreatDetector  # noqa: E402

RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond), detail))
    print(("PASS " if cond else "FAIL ") + name + (f"  {detail}" if detail and not cond else ""))


LIST_A = """# Phishing Army style
#
phish-a-login.com
secure-bank-verify.top
0.0.0.0 ads-evil.net
"""

LIST_B = """! Title: urlhaus filter
! Updated: 2026-11-28
||malware-payload.xyz^
||bad-update-click.click^
https://evil-download.icu/path/to/file.exe
"""


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if "block" in self.path:
            self.send_response(404)
            self.end_headers()
            return
        body = (LIST_A if "a" in self.path else LIST_B).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def main():
    # 1. 行解析
    cases = [
        ("plain.example.com", "plain.example.com"),
        ("0.0.0.0 hosts.example.net", "hosts.example.net"),
        ("||adblock.example.org^", "adblock.example.org"),
        ("https://url.example.io/a/b?x=1", "url.example.io"),
        ("www.stripped.example.com", "stripped.example.com"),
        ("# comment line", None),
        ("! adblock comment", None),
        ("not a domain", None),
        ("", None),
        ("localhost", None),
    ]
    ok = True
    for raw, want in cases:
        got = feeds.parse_line(raw)
        if got != want:
            ok = False
            print(f"  parse {raw!r} -> {got!r}, want {want!r}")
    check("行格式解析（10 种）", ok)

    # 2. 下载合并
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{port}"

    tmp = tempfile.mkdtemp(prefix="feed_test_")
    snap = os.path.join(tmp, "feed_hits.txt")
    settings.FEED_HITS_FILE = snap

    try:
        sync = feeds.FeedSync(
            sources=[("A", base + "/a.txt"), ("B", base + "/b.txt")],
            interval_hours=6, timeout=5, hits_file=snap)
        sync.sync_now(blocking=True)
        check("同步成功", sync.status["state"] == "ok", str(sync.status))
        check("合并去重后 6 条", sync.status["domains"] == 6, str(sync.status))
        check("快照文件已写", os.path.exists(snap))
        with open(snap, encoding="utf-8") as f:
            text = f.read()
        check("快照含来源注释", "SafeBrowse 情报源快照" in text and "A=" in text, text[:120])
        check("快照含域名", "phish-a-login.com" in text and "malware-payload.xyz" in text)

        # 3. 检测器加载并拦截
        det = ThreatDetector()
        det.reload()
        check("检测器读到名单", det.feed_count == 6, str(det.feed_count))
        r = det.check_url("https://phish-a-login.com/login")
        check("命中情报源判危险", r.level == 2 and r.category == "feed", f"{r.level}/{r.category}")
        check("子域也拦", det.check_url("https://a.b.secure-bank-verify.top/").level == 2)
        check("父域规则向下覆盖", det.check_url("https://sub.evil-download.icu/x").level == 2)
        check("无关站点放行", det.check_url("https://github.com/").level == 0)

        # 白名单可豁免情报源误报
        old_trusted = det._trusted
        det._trusted = {"phish-a-login.com"}
        check("白名单可豁免情报源命中",
              det.check_url("https://phish-a-login.com/").level == 0)
        det._gsb = {"phish-a-login.com"}
        check("白名单不能豁免 Google 命中",
              det.check_url("https://phish-a-login.com/").category == "gsb")
        det._trusted = old_trusted
        det._gsb = set()
        check("名单域名不会误判父域",
              not det._match("example.com", set()) and det._match("a.example.com", {"example.com"})
              and not det._match("a.example.com", {"b.example.com"}))

        # 4. 一个源失败、一个成功
        sync2 = feeds.FeedSync(
            sources=[("BAD", base + "/block.txt"), ("A", base + "/a.txt")],
            interval_hours=6, timeout=5, hits_file=snap)
        sync2.sync_now(blocking=True)
        check("部分失败仍然 ok", sync2.status["state"] == "ok", str(sync2.status))
        check("失败原因被记录", "BAD" in (sync2.status.get("error") or ""), str(sync2.status))

        # 5. 全部失败
        sync3 = feeds.FeedSync(
            sources=[("BAD1", base + "/block1"), ("BAD2", base + "/block2")],
            interval_hours=6, timeout=5, hits_file=snap)
        sync3.sync_now(blocking=True)
        check("全部失败报 error", sync3.status["state"] == "error", str(sync3.status))
        check("失败不改动旧快照", os.path.exists(snap))

        # 6. 状态栏文案
        check("有数据时显示条数", "6" in feeds.status_text(sync.status), feeds.status_text(sync.status))
        check("失败文案", "失败" in feeds.status_text({"state": "error", "domains": 0}))
    finally:
        srv.shutdown()

    passed = sum(1 for _, ok2, _ in RESULTS if ok2)
    print(f"\n=== {passed}/{len(RESULTS)} 通过 ===")
    for name, ok2, detail in RESULTS:
        if not ok2:
            print("  FAILED:", name, detail)
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())

