# -*- coding: utf-8 -*-
"""视频兜底验证：注入生效 / mp4 源提示条 / drain 通道读清空"""
import http.server
import json
import os
import socketserver
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["QT_QPA_PLATFORM"] = "offscreen"
os.environ.setdefault("QTWEBENGINE_CHROMIUM_FLAGS", "--disable-gpu --no-sandbox")

BASE = os.path.dirname(os.path.abspath(__file__))
LOG = os.path.join(BASE, "_vf_result.log")
logf = open(LOG, "w", encoding="utf-8")
FAILS = []


def check(cond, msg):
    logf.write(("[PASS] " if cond else "[FAIL] ") + msg + "\n")
    logf.flush()
    if not cond:
        FAILS.append(msg)


tmp = tempfile.mkdtemp(prefix="sb_vf_")
from browser import settings  # noqa: E402
settings.PROFILE_DIR = os.path.join(tmp, "profile")
settings.LOG_DIR = os.path.join(tmp, "logs")
settings.DATA_DIR = os.path.join(tmp, "data")
settings.USER_CONFIG_FILE = os.path.join(settings.DATA_DIR, "config.json")
settings.DOWNLOADS_DIR = os.path.join(tmp, "downloads")
settings.QUARANTINE_DIR = os.path.join(tmp, "quarantine")
settings.HEARTBEAT_FILE = os.path.join(settings.LOG_DIR, "heartbeat.json")
settings.BROWSER_PID_FILE = os.path.join(settings.LOG_DIR, "browser.pid")
settings.SHUTDOWN_FILE = os.path.join(settings.LOG_DIR, "shutdown.flag")
settings.INCIDENT_DIR = os.path.join(tmp, "incidents")
os.makedirs(settings.DATA_DIR, exist_ok=True)

site = os.path.join(BASE, "_vf_site")
os.makedirs(site, exist_ok=True)
with open(os.path.join(site, "test.html"), "w", encoding="utf-8") as f:
    f.write("<!DOCTYPE html><html><head><title>VfTest</title></head><body>"
            "<div id='host'></div></body></html>")


class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **k):
        super().__init__(*a, directory=site, **k)

    def log_message(self, *a):
        pass


srv = socketserver.TCPServer(("127.0.0.1", 0), Handler)
port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()

from PySide6.QtCore import QUrl  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402
app = QApplication([])

from browser.app import MainWindow  # noqa: E402
from browser import video_fallback  # noqa: E402


def pump(seconds, cond=None):
    end = time.time() + seconds
    while time.time() < end:
        app.processEvents()
        if cond and cond():
            return True
        time.sleep(0.02)
    return False


def js(view, expr, timeout=6):
    box = {}
    view.page().runJavaScript(expr, lambda v: box.update(v=v))
    end = time.time() + timeout
    while time.time() < end and "v" not in box:
        app.processEvents()
        time.sleep(0.02)
    return box.get("v")


w = MainWindow()
v = w._add_tab(QUrl(f"http://127.0.0.1:{port}/test.html"))
pump(4, lambda: not v.url().toString().startswith("safe-browse://start/"))
pump(2)

# 1) 兜底脚本已注入并置位
ready = js(v, "window.__sbxVfReady === true")
check(ready is True, "视频兜底脚本已注入")

# 2) 插入 video 完成监听挂载；触发提示条函数 -> 条出现
watched = js(v, """
  var el=document.createElement('video');
  document.getElementById('host').appendChild(el);
  'ok';
""")
pump(1)
js(v, "window.__sbxVfShowBar()")
pump(1)
bar = js(v, "!!document.getElementById('__sbx_vf_bar')")
check(bar is True, "兜底提示条已插入页面")
bar_text = js(v, "document.getElementById('__sbx_vf_bar').innerText")
check("H.264" in (bar_text or ""), f"提示条说明 H.264 原因 文本={bar_text!r}")

# 3) drain 通道：写入 data-open，读回应为该 URL
js(v, """
  var n=document.createElement('div');
  n.id='__sbx_video_fb';
  n.setAttribute('data-open','https://www.bilibili.com/video/BV1');
  document.body.appendChild(n);
  n.getAttribute('data-open');
""")
drain = js(v, video_fallback.DRAIN_JS)
check(drain == "https://www.bilibili.com/video/BV1", f"drain 读回 URL={drain}")
drain2 = js(v, video_fallback.DRAIN_JS)
check(drain2 == "", f"drain 读后已清空 二次={drain2!r}")

# 4) 解析函数容错
check(video_fallback.external_url(None) == "", "external_url(None) 容错")
check(video_fallback.external_url("  https://a.com ") == "https://a.com",
      "external_url 去空白")

srv.shutdown()
logf.write("RESULT: " + ("ALL PASS" if not FAILS else f"FAILED {len(FAILS)}") + "\n")
logf.close()
sys.exit(1 if FAILS else 0)
