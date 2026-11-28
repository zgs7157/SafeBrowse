# -*- coding: utf-8 -*-
"""网络慢提示 + 页面性能档位验证（结果写日志文件）"""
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

LOG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_net_result.log")
log = open(LOG, "w", encoding="utf-8")
FAILS = []


def check(cond, msg):
    log.write(("[PASS] " if cond else "[FAIL] ") + msg + "\n")
    log.flush()
    if not cond:
        FAILS.append(msg)


# ---- 临时数据目录 ----
tmp = tempfile.mkdtemp(prefix="sb_net_")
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
settings.NET_SLOW_SECONDS = 1.0
settings.NET_STALL_SECONDS = 3.0
settings.ENABLE_NET_HINT = True
settings.PERF_MODE = "balanced"
settings.START_PAGE_MODE = "url"
settings.START_PAGE_URL = "about:blank"

from browser import network_status as ns  # noqa: E402

# ---------- 1) 纯逻辑 ----------
check(ns.judge(0.5, 0.2, 5.0, 3.0) == ns.STATE_LOADING, "正常加载 -> loading")
check(ns.judge(1.2, 0.3, 1.0, 3.0) == ns.STATE_SLOW, "耗时超阈值 -> slow")
check(ns.judge(4.0, 3.5, 1.0, 3.0) == ns.STATE_STALLED, "停滞超阈值 -> stalled（优先）")
check(ns.judge(1.0, 2.0, 5.0, 3.0) == ns.STATE_LOADING, "起步 2 秒内不误报停滞")
t_slow, _c = ns.label_text(ns.STATE_SLOW, 0, 6.4, 0.0)
check("加载偏慢" in t_slow and "6.4" in t_slow, f"慢文案={t_slow}")
t_stall, _c = ns.label_text(ns.STATE_STALLED, 0, 8.0, 3.6)
check("卡住" in t_stall and "3.6" in t_stall, f"停滞文案={t_stall}")
check(ns.need_hint(ns.STATE_STALLED) and ns.need_hint(ns.STATE_SLOW)
      and not ns.need_hint(ns.STATE_LOADING), "需要建议的状态判定")
title, body, tips = ns.hint_text(ns.STATE_STALLED, 8.0, 4.0)
check("卡" in title and len(tips) == 4, f"建议标题={title} 条数={len(tips)}")
check("测速" in body or any("测速" in t for t in tips), "建议含测网速")
check(any("流畅优先" in t for t in tips), "建议含性能档位提示")

# ---------- 本地慢站点 ----------
PAGE = b"<html><head><title>NetTest</title></head><body><h1>ok</h1></body></html>"


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/slow"):
            time.sleep(2)      # 2 秒后才响应：触发"偏慢"（阈值 1s）
        elif self.path.startswith("/stall"):
            time.sleep(6)      # 长时间不响应：触发"卡住"（停滞阈值 3s）
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(PAGE)))
        self.end_headers()
        self.wfile.write(PAGE)

    def log_message(self, *a):
        pass


class Srv(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True


srv = Srv(("127.0.0.1", 0), Handler)
port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()

from PySide6.QtCore import QUrl  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402
from PySide6.QtWebEngineCore import QWebEngineSettings  # noqa: E402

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
pump(2, lambda: w.current_view().url().toString() == "about:blank")

# ---------- 2) 偏慢：状态条出现"加载偏慢" ----------
v = w._add_tab(QUrl(f"http://127.0.0.1:{port}/slow"))
w.tabs.setCurrentWidget(v)
pump(2.4, lambda: "加载偏慢" in w.net_label.text())
check("加载偏慢" in w.net_label.text(), f"慢加载状态条={w.net_label.text()}")
check(w._net_current.get("state") == ns.STATE_SLOW,
      f"内部状态={w._net_current.get('state')}")

pump(3.5, lambda: "加载完成" in w.net_label.text())
check("加载完成" in w.net_label.text(), f"完成后状态条={w.net_label.text()}")

# ---------- 3) 卡住：长时间无响应 -> 停滞提示 ----------
v2 = w._add_tab(QUrl(f"http://127.0.0.1:{port}/stall"))
w.tabs.setCurrentWidget(v2)
pump(4.2, lambda: "卡住" in w.net_label.text())
check("卡住" in w.net_label.text(), f"停滞状态条={w.net_label.text()}")
check(w._net_current.get("state") == ns.STATE_STALLED,
      f"内部状态={w._net_current.get('state')}")

# ---------- 4) 性能档位 ----------
WEBGL = QWebEngineSettings.WebAttribute.WebGLEnabled
settings.PERF_MODE = "smooth"
w._apply_perf_mode()
pump(1)
check(js(v, "!!document.getElementById('sb-ext-perf')") is True, "流畅优先 -> CSS 节点已注入")
check(v.page().settings().testAttribute(WEBGL) is False, "流畅优先 -> WebGL 关闭")
anim = js(v, "getComputedStyle(document.body).transitionDuration")
check(anim in ("0s", None) or "0s" in str(anim), f"流畅优先 -> 过渡被压掉 transition={anim}")

settings.PERF_MODE = "quality"
w._apply_perf_mode()
pump(1)
check(js(v, "!document.getElementById('sb-ext-perf')") is True, "切回画质优先 -> 节点移除")
check(v.page().settings().testAttribute(WEBGL) is True, "画质优先 -> WebGL 开启")

# 新标签页在流畅优先下自动带上
settings.PERF_MODE = "smooth"
w._setup_perf_script()
v3 = w._add_tab(QUrl(f"http://127.0.0.1:{port}/page"))
pump(3.5, lambda: "NetTest" in v3.title())
check(js(v3, "!!document.getElementById('sb-ext-perf')") is True,
      "新标签页自动注入性能脚本")

# ---------- 5) 设置页持久化 ----------
from browser import settings_dialog as sd  # noqa: E402
dlg = sd.SettingsDialog(w.detector, None)
idx = [i for i, (_l, k) in enumerate(sd._PERF_OPTIONS) if k == "smooth"][0]
dlg.combo_perf.setCurrentIndex(idx)
dlg.cb_net_hint.setChecked(False)
dlg._save()
check(settings.PERF_MODE == "smooth", f"保存后 PERF_MODE={settings.PERF_MODE}")
check(settings.ENABLE_NET_HINT is False, f"保存后 ENABLE_NET_HINT={settings.ENABLE_NET_HINT}")
cfg = json.load(open(settings.USER_CONFIG_FILE, encoding="utf-8"))
check(cfg.get("perf_mode") == "smooth", f"config perf_mode={cfg.get('perf_mode')}")
check(cfg.get("enable_net_hint") is False, f"config enable_net_hint={cfg.get('enable_net_hint')}")

# 隐藏开关时状态条不再输出
w._set_net_display(ns.STATE_SLOW, 0, 9.9, 0.0)
check(w.net_label.text() == "", "关闭提示开关后状态条置空")

srv.shutdown()
log.write("RESULT: " + ("ALL PASS" if not FAILS else f"FAILED {len(FAILS)}") + "\n")
log.close()
sys.exit(1 if FAILS else 0)
