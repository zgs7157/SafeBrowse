# -*- coding: utf-8 -*-
"""
端到端：真起浏览器主窗口（离屏），加载本地假页面，验证
  1) 色情/赌博直播页 -> 守卫进程命中 -> 调 ban_domain + 换成封禁页
  2) 抖音页 -> 豁免，不动
不污染 data\\blocklist.txt（ban_domain 打桩记录调用）
"""
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

PAGES = {
    "/banana": ("香蕉直播 - 美女主播在线", "<h1>香蕉直播</h1>"
                "<p>百家乐 真人荷官 在线发牌 首存送彩金</p>"),
    "/douyin": ("抖音-记录美好生活", "<h1>抖音</h1><p>色情 裸聊 直播间 在线观看</p>"),
    "/news": ("新闻中心", "<p>今日要闻：多地降温，出行注意保暖。</p>"),
}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        title, body = PAGES.get(self.path, ("404", "<p>not found</p>"))
        html = (f"<!DOCTYPE html><html><head><meta charset='utf-8'>"
                f"<title>{title}</title></head><body>{body}</body></html>")
        data = html.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):  # 静音
        pass


srv = HTTPServer(("127.0.0.1", 0), Handler)
port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()
BASE = f"http://127.0.0.1:{port}"

from PySide6.QtCore import QTimer, QUrl  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from browser import settings  # noqa: E402

# 关掉与本次验证无关的后台同步，缩短启动时间
settings.ENABLE_FEED = False
settings.ENABLE_GSB = False
settings.ENABLE_LIVE_GUARD = True
settings.LIVE_GUARD_INTERVAL = 1.0

from browser.app import MainWindow  # noqa: E402
from shield.detector import ThreatDetector  # noqa: E402

PASS = 0
FAIL = 0


def check(desc, cond, extra=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"[PASS] {desc}")
    else:
        FAIL += 1
        print(f"[FAIL] {desc}  {extra}")


app = QApplication(sys.argv)
win = MainWindow()
win.show()

banned_calls = []
real_ban = win.detector.ban_domain


def fake_ban(domain, reason="", detail=""):
    banned_calls.append((domain, reason, detail))
    return True


win.detector.ban_domain = fake_ban

state = {"step": 0}


def load(path):
    win.current_view().load(QUrl(BASE + path))


def step1():
    print("---- 步骤1：加载香蕉直播假页面 ----")
    check("守卫进程已启动", win.vision is not None and win.vision.alive,
          getattr(win.vision, "last_error", ""))
    load("/banana")
    QTimer.singleShot(4500, step2)


def step2():
    url = win.current_view().url().toString()
    check("香蕉直播被换成封禁页", url.startswith("safe-browse://blocked/"), url)
    check("调用了 ban_domain", len(banned_calls) >= 1, banned_calls)
    if banned_calls:
        check("ban_domain 原因为内容管控",
              banned_calls[0][1] == "内容管控封杀", banned_calls[0])
        check("ban_domain 带了判定详情", bool(banned_calls[0][2]), banned_calls[0])
    check("拦截计数 +1", win._blocked_count >= 1, win._blocked_count)
    check("状态栏提示封杀", "内容管控封杀" in win.status_label.text(),
          win.status_label.text())
    check("状态徽标变红（已拦截）", win.shield_label.text().strip() == "已拦截",
          win.shield_label.text())
    check("事件日志已写",
          os.path.exists(os.path.join(settings.INCIDENT_DIR,
                                      "live_guard.log.jsonl")))
    print("---- 步骤2：加载抖音页面（应豁免）----")
    load("/douyin")
    QTimer.singleShot(4500, step3)


def step3():
    url = win.current_view().url().toString()
    check("抖音页未被封杀", url.endswith("/douyin"), url)
    check("抖音页没有新增 ban 调用", len(banned_calls) == 1, banned_calls)
    print("---- 步骤3：加载正常新闻页 ----")
    load("/news")
    QTimer.singleShot(3500, step4)


def step4():
    url = win.current_view().url().toString()
    check("正常页未被封杀", url.endswith("/news"), url)
    check("帧计数 > 0", bool(win.vision and win.vision.frames > 0),
          getattr(win.vision, "frames", None))
    finish()


def finish():
    global PASS, FAIL
    try:
        win.vision.stop()
    except Exception:  # noqa: BLE001
        pass
    print()
    print(f"RESULT {PASS}/{PASS + FAIL} passed, {FAIL} failed")
    print("ALLPASS" if FAIL == 0 else "HASFAIL")
    app.exit(0 if FAIL == 0 else 1)


QTimer.singleShot(1500, step1)
code = app.exec()
srv.shutdown()
sys.exit(code)
