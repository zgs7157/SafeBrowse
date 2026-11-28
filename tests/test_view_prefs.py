# -*- coding: utf-8 -*-
"""运行时偏好验证（结果写日志文件，避免 PowerShell 吞中文 stdout）"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

LOG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_prefs_result.log")
log = open(LOG, "w", encoding="utf-8")
FAILS = []


def check(cond, msg):
    log.write(("[PASS] " if cond else "[FAIL] ") + msg + "\n")
    log.flush()
    if not cond:
        FAILS.append(msg)


os.environ["QT_QPA_PLATFORM"] = "offscreen"
os.environ.setdefault("QTWEBENGINE_CHROMIUM_FLAGS", "--disable-gpu --no-sandbox")

from PySide6.QtWidgets import QApplication  # noqa: E402
app = QApplication([])

from browser import settings  # noqa: E402
settings.ENABLE_JS = False
settings.ENABLE_IMAGES = False
settings.PAGE_ZOOM = 1.25
settings.START_PAGE_MODE = "url"
settings.START_PAGE_URL = "about:blank"

from browser.app import MainWindow  # noqa: E402
from PySide6.QtWebEngineCore import QWebEngineSettings  # noqa: E402

JS = QWebEngineSettings.WebAttribute.JavascriptEnabled
IMG = QWebEngineSettings.WebAttribute.AutoLoadImages

w = MainWindow()


def pump(seconds, cond):
    """跑事件循环直到条件满足或超时"""
    end = time.time() + seconds
    while time.time() < end:
        app.processEvents()
        if cond():
            return True
        time.sleep(0.02)
    return False


pump(3, lambda: w.current_view().url().toString() == "about:blank")
v = w.current_view()
st = v.page().settings()
check(st.testAttribute(JS) is False, "首标签 JS 关闭")
check(st.testAttribute(IMG) is False, "首标签 图片关闭")
check(abs(v.zoomFactor() - 1.25) < 1e-6, f"首标签 缩放={v.zoomFactor()}")
check(v.url().toString() == "about:blank", f"首标签 URL={v.url().toString()}")

v2 = w._add_tab()
st2 = v2.page().settings()
check(st2.testAttribute(JS) is False and st2.testAttribute(IMG) is False,
      "新标签继承 JS/图片")
check(abs(v2.zoomFactor() - 1.25) < 1e-6, f"新标签 缩放={v2.zoomFactor()}")

settings.ENABLE_JS = True
settings.ENABLE_IMAGES = True
settings.PAGE_ZOOM = 1.0
w._apply_browser_prefs()
check(st.testAttribute(JS) is True and st.testAttribute(IMG) is True,
      "保存后已打开标签 JS/图片 即时恢复")
check(abs(v.zoomFactor() - 1.0) < 1e-6 and abs(v2.zoomFactor() - 1.0) < 1e-6,
      f"保存后已打开标签 缩放恢复={v.zoomFactor()}/{v2.zoomFactor()}")

settings.START_PAGE_MODE = "start"
v3 = w._add_tab()
pump(3, lambda: v3.url().toString().startswith("safe-browse://start/"))
check(v3.url().toString().startswith("safe-browse://start/"),
      f"内置起始页 URL={v3.url().toString()}")

log.write("RESULT: " + ("ALL PASS" if not FAILS else f"FAILED {len(FAILS)}") + "\n")
log.close()
sys.exit(1 if FAILS else 0)
