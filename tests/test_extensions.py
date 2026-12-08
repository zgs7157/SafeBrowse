# -*- coding: utf-8 -*-
"""扩展库验证：注入生效 / 关闭移除 / 持久化"""
import http.server
import json
import os
import shutil
import socketserver
import sys
import threading
import time
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["QT_QPA_PLATFORM"] = "offscreen"
os.environ.setdefault("QTWEBENGINE_CHROMIUM_FLAGS", "--disable-gpu --no-sandbox")

BASE = os.path.dirname(os.path.abspath(__file__))
LOG = os.path.join(BASE, "_ext_result.log")
logf = open(LOG, "w", encoding="utf-8")
FAILS = []


def check(cond, msg):
    logf.write(("[PASS] " if cond else "[FAIL] ") + msg + "\n")
    logf.flush()
    if not cond:
        FAILS.append(msg)


# 临时数据目录，避免污染项目 profile / logs
tmp = tempfile.mkdtemp(prefix="sb_ext_")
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
settings.INCIDENT_DIR = os.path.join(settings.LOG_DIR, "incidents")
os.makedirs(settings.DATA_DIR, exist_ok=True)
settings.ENABLED_EXTENSIONS = ["adblock"]

# 本地测试页：含典型广告容器
site = os.path.join(BASE, "_ext_site")
os.makedirs(site, exist_ok=True)
with open(os.path.join(site, "test.html"), "w", encoding="utf-8") as f:
    f.write("<!DOCTYPE html><html><head><title>ExtTest</title></head><body>"
            "<div class='ad' id='adbox'>AD BOX</div>"
            "<div class='adsbygoogle'>AD</div>"
            "<p id='main'>正文内容</p></body></html>")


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
# 用真实标签页加载测试页
v = w._add_tab(QUrl(f"http://127.0.0.1:{port}/test.html"))
pump(4, lambda: not v.url().toString().startswith("safe-browse://start/"))
pump(2)

# 1) 默认启用的广告拦截应已注入
node = js(v, "!!document.getElementById('sb-ext-adblock')")
hidden = js(v, "getComputedStyle(document.getElementById('adbox')).display")
check(node, "广告拦截样式节点已注入")
check(hidden == "none", f"广告容器被隐藏 display={hidden}")
# 正文不能被误伤
main_disp = js(v, "getComputedStyle(document.getElementById('main')).display")
check(main_disp != "none", f"正文未误伤 display={main_disp}")

# 2) 追加启用深色模式 -> 立即生效
settings.ENABLED_EXTENSIONS = ["adblock", "dark"]
w._apply_extensions()
pump(1)
check(js(v, "!!document.getElementById('sb-ext-dark')"), "深色模式即时注入")
filter_val = js(v, "getComputedStyle(document.documentElement).filter")
check(filter_val not in (None, "", "none"), f"深色模式滤镜已应用 filter={filter_val}")

# 3) 全部关闭 -> 节点被移除
settings.ENABLED_EXTENSIONS = []
w._apply_extensions()
pump(1)
check(js(v, "!document.getElementById('sb-ext-adblock')"), "关闭后广告拦截节点已移除")
check(js(v, "!document.getElementById('sb-ext-dark')"), "关闭后深色模式节点已移除")

# 4) 持久化
settings.ENABLED_EXTENSIONS = ["adblock", "reading"]
w._persist_extensions()
cfg = json.load(open(settings.USER_CONFIG_FILE, encoding="utf-8"))
check(cfg.get("enabled_extensions") == ["adblock", "reading"],
      f"config.json 已保存 enabled_extensions={cfg.get('enabled_extensions')}")

# 5) 扩展定义完整性
from browser import extensions  # noqa: E402
check(len(extensions.EXTENSIONS) == 7, f"扩展数量={len(extensions.EXTENSIONS)}")
for e in extensions.EXTENSIONS:
    if e["kind"] == "style":
        check("{" in extensions.style_script(e) and "sb-ext-" in extensions.style_script(e),
              f"{e['id']} 注入脚本可生成")
check(extensions.translate_url("hello world").endswith("hello%20world"),
      "翻译链接编码正确")

srv.shutdown()
logf.write("RESULT: " + ("ALL PASS" if not FAILS else f"FAILED {len(FAILS)}") + "\n")
logf.close()
sys.exit(1 if FAILS else 0)
