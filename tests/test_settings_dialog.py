# -*- coding: utf-8 -*-
"""设置对话框离屏测试：黑/白名单增删、阈值、开关、持久化、检测器联动"""
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

tmp = tempfile.mkdtemp(prefix="sb_settings_")
from browser import settings  # noqa: E402
settings.DATA_DIR = tmp
settings.BLOCKLIST_FILE = os.path.join(tmp, "blocklist.txt")
settings.TRUSTED_FILE = os.path.join(tmp, "trusted.txt")
settings.USER_CONFIG_FILE = os.path.join(tmp, "config.json")

with open(settings.BLOCKLIST_FILE, "w", encoding="utf-8") as f:
    f.write("# 内置测试域\nmalware.testing.google.test\n")
with open(settings.TRUSTED_FILE, "w", encoding="utf-8") as f:
    f.write("github.com\n")

os.environ["QT_QPA_PLATFORM"] = "offscreen"

from PySide6.QtWidgets import QApplication  # noqa: E402
from shield.detector import ThreatDetector   # noqa: E402
from browser.settings_dialog import SettingsDialog  # noqa: E402

app = QApplication([])
det = ThreatDetector()
dlg = SettingsDialog(det, None)

# 1) 黑名单加载
items = [dlg.tab_block.list.item(i).text() for i in range(dlg.tab_block.list.count())]
assert items == ["malware.testing.google.test"], items
trust = [dlg.tab_trust.list.item(i).text() for i in range(dlg.tab_trust.list.count())]
assert trust == ["github.com"], trust
print("[PASS] 黑/白名单加载")

# 2) 添加域名（非法输入会弹模态框，离屏环境不测该分支）
dlg.tab_block.input.setText("evil.example.com")
dlg.tab_block._add()
dlg.tab_trust.input.setText("bing.com")
dlg.tab_trust._add()

# 3) 修改阈值与开关
dlg.spin_block.setValue(10)
dlg.spin_warn.setValue(5)
dlg.cb_blocklist.setChecked(False)
dlg.cb_heuristic.setChecked(True)

# 4) 保存（不走 exec，直接调用内部保存逻辑）
dlg._save()

# 5) 验证文件
lines = [l.strip() for l in open(settings.BLOCKLIST_FILE, encoding="utf-8")
         if l.strip()]
assert "# 内置测试域" in lines and "malware.testing.google.test" in lines \
    and "evil.example.com" in lines, lines
trust_lines = [l.strip() for l in open(settings.TRUSTED_FILE, encoding="utf-8")
               if l.strip()]
assert "bing.com" in trust_lines and "github.com" in trust_lines, trust_lines
print("[PASS] 黑/白名单写回（注释保留）")

# 6) 验证内存与持久化
assert settings.BLOCK_THRESHOLD == 10 and settings.WARN_THRESHOLD == 5
assert settings.ENABLE_BLOCKLIST is False
cfg = json.load(open(settings.USER_CONFIG_FILE, encoding="utf-8"))
assert cfg["block_threshold"] == 10 and cfg["warn_threshold"] == 5
assert cfg["enable_blocklist"] is False, cfg
print("[PASS] 阈值/开关内存生效 + config.json 持久化")

# 7) 检测器联动
r = det.check_url("http://malware.testing.google.test/")
assert r.category != "blocklist", r  # 黑名单已关闭（启发式兜底仍可能拦，属正常）
settings.ENABLE_BLOCKLIST = True
r = det.check_url("http://malware.testing.google.test/")
assert r.level == 2 and r.category == "blocklist", r  # 黑名单重新打开 -> 命中黑名单
settings.WARN_THRESHOLD = 1
r = det.check_url("http://secure-bank-login.xyz/")
assert r.level >= 1, r          # 阈值调低 -> 低分也可疑
print("[PASS] 检测器即时联动（开关/阈值）")

# 8) 恢复默认阈值（防污染）
settings.WARN_THRESHOLD = 3
settings.BLOCK_THRESHOLD = 8
settings.ENABLE_BLOCKLIST = True
print("ALL PASS")
