# -*- coding: utf-8 -*-
"""「通用」「浏览控制」设置页测试：启动页/搜索引擎/下载目录/脚本/图片/缩放/清除数据"""
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

tmp = tempfile.mkdtemp(prefix="sb_general_")
from browser import settings  # noqa: E402
settings.DATA_DIR = tmp
settings.BLOCKLIST_FILE = os.path.join(tmp, "blocklist.txt")
settings.TRUSTED_FILE = os.path.join(tmp, "trusted.txt")
settings.USER_CONFIG_FILE = os.path.join(tmp, "config.json")
settings.DOWNLOADS_DIR = tmp
settings.QUARANTINE_DIR = os.path.join(tmp, "quarantine")

with open(settings.BLOCKLIST_FILE, "w", encoding="utf-8") as f:
    f.write("# 测试\nmalware.testing.google.test\n")
with open(settings.TRUSTED_FILE, "w", encoding="utf-8") as f:
    f.write("github.com\n")

os.environ["QT_QPA_PLATFORM"] = "offscreen"

from PySide6.QtWidgets import QApplication, QMessageBox  # noqa: E402
from shield.detector import ThreatDetector   # noqa: E402
import browser.settings_dialog as sd         # noqa: E402
from browser import ui                        # noqa: E402

# 离屏环境屏蔽模态框（否则会阻塞）
sd.QMessageBox.warning = staticmethod(lambda *a, **k: QMessageBox.Ok)
sd.QMessageBox.information = staticmethod(lambda *a, **k: QMessageBox.Ok)
sd.QMessageBox.critical = staticmethod(lambda *a, **k: QMessageBox.Critical)
sd.QMessageBox.question = staticmethod(lambda *a, **k: QMessageBox.Yes)

app = QApplication([])
det = ThreatDetector()
dlg = sd.SettingsDialog(det, None)

# 1) 7 个标签页齐全
from PySide6.QtWidgets import QTabWidget  # noqa: E402
tw = dlg.findChild(QTabWidget)
names = [tw.tabText(i) for i in range(tw.count())]
assert names == ["黑名单", "白名单", "防护参数", "威胁情报", "内容管控",
                 "通用", "浏览控制"], names
print("[PASS] 7 个标签页：", " / ".join(names))

# 2) 通用页初始值与 settings 一致
assert dlg.combo_start.currentData() == settings.START_PAGE_MODE
assert dlg.combo_engine.currentData() in [
    t for _n, t in sd._SEARCH_ENGINES] or dlg.combo_engine.currentData() == "__custom__"
assert dlg.edit_download_dir.text() == settings.DOWNLOADS_DIR
assert dlg.cb_js.isChecked() == settings.ENABLE_JS
assert dlg.cb_images.isChecked() == settings.ENABLE_IMAGES
print("[PASS] 通用/浏览控制初始值读取")

# 3) 修改并保存：自定义启动页 + 百度搜索 + 新下载目录 + 脚本/图片关闭 + 125%
dlg.combo_start.setCurrentIndex(1)                      # 自定义网址
dlg.edit_start_url.setText("www.bilibili.com")           # 自动补 https://
dlg.combo_engine.setCurrentIndex(1)                      # 百度
dlg.edit_download_dir.setText(os.path.join(tmp, "dl2"))
dlg.cb_js.setChecked(False)
dlg.cb_images.setChecked(False)
dlg.combo_zoom.setCurrentIndex(2)                        # 125%
dlg._save()

assert settings.START_PAGE_MODE == "url", settings.START_PAGE_MODE
assert settings.START_PAGE_URL == "https://www.bilibili.com", settings.START_PAGE_URL
assert settings.SEARCH_URL == "https://www.baidu.com/s?wd={q}", settings.SEARCH_URL
assert settings.DOWNLOADS_DIR == os.path.join(tmp, "dl2"), settings.DOWNLOADS_DIR
assert settings.ENABLE_JS is False and settings.ENABLE_IMAGES is False
assert abs(settings.PAGE_ZOOM - 1.25) < 1e-6, settings.PAGE_ZOOM
assert os.path.isdir(settings.DOWNLOADS_DIR)             # 目录已自动创建
cfg = json.load(open(settings.USER_CONFIG_FILE, encoding="utf-8"))
assert cfg["start_page_mode"] == "url" and cfg["search_url"].startswith("https://www.baidu.com")
assert cfg["downloads_dir"] == settings.DOWNLOADS_DIR
assert cfg["enable_js"] is False and cfg["enable_images"] is False
assert cfg["page_zoom"] == 1.25
print("[PASS] 通用/浏览控制保存：内存生效 + config.json 持久化")

# 4) 自定义搜索模板缺 {q} 被拒绝
dlg.combo_engine.setCurrentIndex(dlg.combo_engine.count() - 1)   # 自定义
dlg.edit_engine_custom.setText("https://example.com/search?word=abc")
dlg._save()
assert settings.SEARCH_URL == "https://www.baidu.com/s?wd={q}", settings.SEARCH_URL
print("[PASS] 非法自定义搜索模板被拒绝（保持原值）")

dlg.edit_engine_custom.setText("https://s.example.com/?word={q}")
dlg._save()
assert settings.SEARCH_URL == "https://s.example.com/?word={q}", settings.SEARCH_URL
print("[PASS] 合法自定义搜索模板可保存")

# 5) 起始页搜索框：必应 -> name=q；百度 -> name=wd；自定义 -> 自定义参数名
html_bing = ui.start_page_html("https://www.bing.com/search?q={q}")
assert 'action="https://www.bing.com/search"' in html_bing, html_bing[:200]
assert 'name="q"' in html_bing
html_baidu = ui.start_page_html("https://www.baidu.com/s?wd={q}")
assert 'action="https://www.baidu.com/s"' in html_baidu
assert 'name="wd"' in html_baidu
html_custom = ui.start_page_html("https://s.example.com/?word={q}")
assert 'name="word"' in html_custom
html_none = ui.start_page_html("https://example.com/")
assert '<form class="search"' not in html_none
print("[PASS] 起始页搜索框参数名按引擎正确生成")

# 6) 清除浏览数据：隔离区清空（含只读文件）
qdir = settings.QUARANTINE_DIR
os.makedirs(qdir, exist_ok=True)
ro = os.path.join(qdir, "bad.exe.blocked")
with open(ro, "wb") as f:
    f.write(b"MZ" + b"\x00" * 100)
os.chmod(ro, 0o444)                                     # 只读
with open(os.path.join(qdir, "note.txt"), "w", encoding="utf-8") as f:
    f.write("x")
dlg._clear_browsing_data()
assert os.listdir(qdir) == [], os.listdir(qdir)
print("[PASS] 清除浏览数据：隔离区全部清空（含只读文件）")

print("ALL PASS")
