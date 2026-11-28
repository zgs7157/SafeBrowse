# -*- coding: utf-8 -*-
"""离屏加载抖音网页版，验证硬件加速模式下页面渲染正常（不黑屏、非空白）"""
import os
import sys
import time

os.environ["QT_QPA_PLATFORM"] = "offscreen"
os.environ["QTWEBENGINE_CHROMIUM_FLAGS"] = " ".join([
    "--disable-plugins", "--disable-pdf-plugin", "--disable-sync",
    "--no-default-browser-check", "--disable-background-networking",
    "--disable-component-update",
])  # 本地会话：硬件加速（不加 --disable-gpu）

from PySide6.QtWidgets import QApplication
from PySide6.QtWebEngineWidgets import QWebEngineView
from PySide6.QtWebEngineCore import QWebEnginePage, QWebEngineSettings
from PySide6.QtCore import QTimer, QUrl
from PySide6.QtGui import QImage

app = QApplication(sys.argv)

view = QWebEngineView()
view.resize(1280, 900)
page = view.page()
page.settings().setAttribute(QWebEngineSettings.WebAttribute.WebGLEnabled, True)
page.settings().setAttribute(QWebEngineSettings.WebAttribute.LocalContentCanAccessRemoteUrls, True)
page.settings().setAttribute(QWebEngineSettings.WebAttribute.PlaybackRequiresUserGesture, False)

state = {"finished": False, "err": "", "frames": [], "loaded": None}


def on_load_finished(ok):
    state["finished"] = True
    state["loaded"] = ok


page.loadFinished.connect(on_load_finished)

view.setUrl(QUrl("https://www.douyin.com/"))

start = time.time()
while not state["finished"] and time.time() - start < 30:
    app.processEvents()
    time.sleep(0.1)

print("loadFinished =", state["finished"], "ok =", state["loaded"])

# 再等 JS 渲染出内容
deadline = time.time() + 8
while time.time() < deadline:
    app.processEvents()
    time.sleep(0.2)

view.grab().save(os.path.join(os.path.dirname(os.path.abspath(__file__)), "douyin_render.png"))
img = QImage(os.path.join(os.path.dirname(os.path.abspath(__file__)), "douyin_render.png"))
print("截图尺寸:", img.width(), "x", img.height())

# 平均亮度
gray = img.convertToFormat(QImage.Format.Format_Grayscale8)
w, h = gray.width(), gray.height()
step = max(1, min(w, h) // 80)
total = 0
cnt = 0
for y in range(0, h, step):
    for x in range(0, w, step):
        total += gray.pixelColor(x, y).red()
        cnt += 1
print("平均亮度: %.1f%%" % (100.0 * total / (255.0 * cnt)))

# 页面内容摘要（标题 + 文本量）
title = page.title()
print("页面标题:", repr(title))
js = """
(function(){
  var t = document.body ? document.body.innerText : '';
  return {len: t.length, hasVideo: !!document.querySelector('video'),
          imgs: document.images ? document.images.length : 0,
          text: t.slice(0, 80)};
})()
"""
page.runJavaScript(js, lambda r: (print("JS 结果:", r), state.update(r=r)))
deadline = time.time() + 5
while "r" not in state and time.time() < deadline:
    app.processEvents()
    time.sleep(0.1)

print("done")
