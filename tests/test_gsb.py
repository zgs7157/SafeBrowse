# -*- coding: utf-8 -*-
"""
Google Safe Browsing 情报链路测试（不需要真实 API Key）
  1. 客户端：URL 组装、v5 响应解析、缓存时长
  2. 同步器：批量送检 -> 命中固化到本地文件
  3. 检测器：固化后的域名离线也能拦截
用法：python tests\test_gsb.py
"""
import json
import os
import sys
import tempfile
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from browser import settings            # noqa: E402
from shield import gsb_sync, safebrowsing   # noqa: E402
from shield.detector import ThreatDetector  # noqa: E402

BAD = "gsb-sync-test.com"
CLEAN = "github.com"

RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond), detail))
    print(("PASS " if cond else "FAIL ") + name + (f"  {detail}" if detail and not cond else ""))


class FakeGoogle(BaseHTTPRequestHandler):
    """模拟 v5/urls:search：含 BAD 的网址返回威胁，其余返回空"""

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        # 真实网关只认 urls，传 urls[] 会回 400 Unknown name "urls[]"
        if "urls[]" in qs:
            body = b'{"error":{"code":400,"message":"Unknown name \\"urls[]\\""}}'
            self.send_response(400)
            self.end_headers()
            self.wfile.write(body)
            return
        urls = qs.get("urls") or []
        if qs.get("alt") != ["json"]:
            # 真实接口默认回二进制 protobuf，必须带 alt=json
            self.send_response(200)
            self.send_header("Content-Type", "application/x-protobuf")
            self.end_headers()
            self.wfile.write(b"\x0a\x10not-json-protobuf")
            return
        if not qs.get("key"):
            self.send_response(403)
            self.end_headers()
            self.wfile.write(b'{"error":{"code":403}}')
            return
        threats = [{"url": u, "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING"]}
                   for u in urls if BAD in u]
        body = json.dumps({"threats": threats, "cacheDuration": "120s"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def main():
    tmp = tempfile.mkdtemp(prefix="gsb_test_")
    hits_file = os.path.join(tmp, "gsb_hits.txt")
    settings.GSB_HITS_FILE = hits_file

    srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeGoogle)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    old_endpoint = safebrowsing.ENDPOINT
    safebrowsing.ENDPOINT = f"http://127.0.0.1:{port}/v5/urls:search"

    try:
        # 1. 客户端
        client = safebrowsing.SafeBrowsingClient("FAKE_KEY", proxy="", timeout=5)
        check("客户端识别已配置", client.configured)
        r = client.search([f"http://{BAD}/x", f"https://{CLEAN}/"])
        check("查询成功", r.ok, r.error)
        check("命中 1 条", len(r.threats) == 1, str(r.threats))
        check("解析缓存时长 120s", r.ttl == 120, str(r.ttl))
        check("无 Key 时给出错误", not safebrowsing.SafeBrowsingClient("").search(["http://a/"]).ok)

        # 2. 同步器 -> 本地固化
        det = ThreatDetector()
        det.reload()
        before = det.gsb_count
        sync = gsb_sync.GsbSync(client, det, interval_minutes=30)
        sync.note_visit(f"http://{BAD}/download")
        sync.note_visit(f"https://{CLEAN}/")
        sync.note_visit(f"http://{BAD}/download")   # 重复应被去重
        check("待查队列去重", len(sync._pending) == 2, str(sync._pending))
        sync.sync_now(blocking=True)
        check("同步状态 ok", sync.status["state"] == "ok", str(sync.status))
        check("新增命中 1 条", sync.status["hits"] == 1, str(sync.status))
        check("检测器命中数 +1", det.gsb_count == before + 1, f"{before}->{det.gsb_count}")

        # 3. 本地名单生效（无需联网）
        res = det.check_url(f"http://{BAD}/anything")
        check("命中 gsb 判定为危险", res.level == 2 and res.category == "gsb",
              f"{res.level}/{res.category}/{res.reason}")
        check("子域也拦", det.check_url(f"http://a.b.{BAD}/").level == 2)
        check("正常站点放行", det.check_url(f"https://{CLEAN}/").level == 0)
        check("固化的文件已写入", os.path.exists(hits_file))
        with open(hits_file, encoding="utf-8") as f:
            content = f.read()
        check("文件含命中域名与威胁类型", BAD in content and "MALWARE" in content, content)

        # 4. 重启后仍生效（重新加载名单）
        det2 = ThreatDetector()
        check("重启后仍拦截", det2.check_url(f"http://{BAD}/").level == 2)

        # 5. 缓存命中不再重复请求
        calls = {"n": 0}
        orig = client.search

        def counted(urls):
            calls["n"] += 1
            return orig(urls)

        client.search = counted
        sync2 = gsb_sync.GsbSync(client, det, interval_minutes=30)
        sync2.cache = sync.cache
        sync2.note_visit(f"http://{BAD}/download")
        sync2.sync_now(blocking=True)
        check("已缓存条目不重复请求", calls["n"] == 0, str(calls))

        # 6. 状态栏文案
        text = gsb_sync.status_text({"state": "disabled"})
        check("未启用文案", "未启用" in text, text)
        text2 = gsb_sync.status_text({"state": "ok", "last_sync": 1700000000,
                                      "offline_hits": 3})
        check("状态栏含命中数", "命中 3" in text2, text2)

        # 7. 失败重试：错误 Key 那一刻整批回队
        bad_client = safebrowsing.SafeBrowsingClient("", timeout=3)
        sync3 = gsb_sync.GsbSync(bad_client, det, interval_minutes=30)
        sync3.note_visit("http://needs-retry.example/")
        sync3.sync_now(blocking=True)
        check("无 Key 时状态不可用", sync3.status["state"] == "disabled", str(sync3.status))
        check("失败的条目回到队列", len(sync3._pending) == 1, str(sync3._pending))
    finally:
        safebrowsing.ENDPOINT = old_endpoint
        srv.shutdown()

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    total = len(RESULTS)
    print(f"\n=== {passed}/{total} 通过 ===")
    for name, ok, detail in RESULTS:
        if not ok:
            print("  FAILED:", name, detail)
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())


