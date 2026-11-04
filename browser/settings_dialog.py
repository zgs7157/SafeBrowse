# -*- coding: utf-8 -*-
"""
设置对话框：黑名单/白名单编辑、威胁阈值、防护开关
所有修改保存后立即热加载并持久化到 data\config.json
"""
import json
import re

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QCheckBox, QDialog, QGridLayout, QHBoxLayout,
                               QLabel, QLineEdit, QListWidget, QMessageBox,
                               QPushButton, QSpinBox, QTabWidget, QVBoxLayout,
                               QWidget)

from browser import settings

_DOMAIN_RE = re.compile(r"^[a-z0-9]([a-z0-9.\-]*[a-z0-9])?$", re.IGNORECASE)


class _ListTab(QWidget):
    """黑名单 / 白名单编辑页"""

    def __init__(self, path, title, hint, parent=None):
        super().__init__(parent)
        self._path = path
        self._title = title
        self._lines = []          # 原始行（含 # 注释，保存时保留）
        self._saved = True

        lay = QVBoxLayout(self)
        tip = QLabel(hint)
        tip.setWordWrap(True)
        tip.setStyleSheet("color:#667;font-size:12px;")
        lay.addWidget(tip)

        self.list = QListWidget()
        lay.addWidget(self.list, 1)

        row = QHBoxLayout()
        self.input = QLineEdit()
        self.input.setPlaceholderText("输入域名，如 bad.example.com")
        self.input.returnPressed.connect(self._add)
        row.addWidget(self.input, 1)
        btn_add = QPushButton("添加")
        btn_add.clicked.connect(self._add)
        btn_del = QPushButton("删除选中")
        btn_del.clicked.connect(self._remove)
        row.addWidget(btn_add)
        row.addWidget(btn_del)
        lay.addLayout(row)
        self._dirty_label = QLabel("")
        self._dirty_label.setStyleSheet("color:#c00;font-size:12px;")
        lay.addWidget(self._dirty_label)

    # ---- 读取 / 显示 ----
    def load(self):
        self._lines = self._read_lines()
        self._refresh_list()
        self._saved = True

    def _read_lines(self):
        out = []
        try:
            with open(self._path, "r", encoding="utf-8") as f:
                for line in f:
                    out.append(line.rstrip("\r\n"))
        except OSError:
            pass
        return out

    def _refresh_list(self):
        self.list.clear()
        for line in self._lines:
            s = line.strip()
            if s and not s.startswith("#"):
                self.list.addItem(s)

    # ---- 添加 / 删除 ----
    def _add(self):
        raw = self.input.text().strip().lower()
        self.input.clear()
        if not raw:
            return
        if not _DOMAIN_RE.match(raw):
            QMessageBox.warning(self, "格式错误",
                                "请输入有效域名（字母/数字/./-），不要带 http:// 或路径。")
            return
        if any(s == raw for s in self._lines if s.strip() and not s.startswith("#")):
            self.statusBarLike("已存在：" + raw)
            return
        self._lines.append(raw)
        self._refresh_list()
        self._mark_dirty()
        self.statusBarLike(f"已添加：{raw}")

    def _remove(self):
        items = self.list.selectedItems()
        if not items:
            self.statusBarLike("请先选中要删除的条目")
            return
        for it in items:
            name = it.text()
            self._lines = [l for l in self._lines if l.strip() != name]
        self._refresh_list()
        self._mark_dirty()
        self.statusBarLike(f"已删除：{len(items)} 条")

    def _mark_dirty(self):
        self._saved = False
        self._dirty_label.setText("有未保存修改，点「保存」生效")

    def statusBarLike(self, msg):
        self._dirty_label.setText(msg)

    # ---- 保存 ----
    def save(self):
        if self._saved:
            return True
        try:
            import os
            os.makedirs(os.path.dirname(self._path), exist_ok=True)
            with open(self._path, "w", encoding="utf-8") as f:
                f.write("\n".join(l.rstrip("\r\n") for l in self._lines) + "\n")
        except OSError as e:
            QMessageBox.critical(self, "保存失败", f"写入 {self._path} 失败：{e}")
            return False
        self._saved = True
        self._dirty_label.setText("")
        return True


class SettingsDialog(QDialog):
    """设置对话框（主窗口工具栏「⚙设置」打开）"""

    def __init__(self, detector, parent=None):
        super().__init__(parent)
        self.detector = detector
        self.setWindowTitle("SafeBrowse 设置")
        self.resize(640, 500)

        lay = QVBoxLayout(self)

        tabs = QTabWidget()
        self.tab_block = _ListTab(
            settings.BLOCKLIST_FILE, "黑名单",
            "黑名单域名会被直接拦截（支持子域匹配）。内置了 Google 官方恶意测试域，"
            "可自行增删。每行一个，支持 # 注释。")
        self.tab_trust = _ListTab(
            settings.TRUSTED_FILE, "白名单",
            "白名单站点会跳过启发式低置信检查（高置信危险仍会拦截）。每行一个。")
        tabs.addTab(self.tab_block, "黑名单")
        tabs.addTab(self.tab_trust, "白名单")
        tabs.addTab(self._build_params_tab(), "防护参数")
        lay.addWidget(tabs, 1)

        btns = QHBoxLayout()
        btns.addStretch(1)
        btn_save = QPushButton("保存")
        btn_save.setStyleSheet("font-weight:600;")
        btn_save.clicked.connect(self._save)
        btn_cancel = QPushButton("取消")
        btn_cancel.clicked.connect(self.reject)
        btns.addWidget(btn_cancel)
        btns.addWidget(btn_save)
        lay.addLayout(btns)

        self.tab_block.load()
        self.tab_trust.load()

    # ---- 防护参数页 ----
    def _build_params_tab(self):
        w = QWidget()
        grid = QGridLayout(w)

        grid.addWidget(QLabel("危险拦截阈值（评分 ≥ 此值直接拦截）"), 0, 0)
        self.spin_block = QSpinBox()
        self.spin_block.setRange(1, 100)
        self.spin_block.setValue(settings.BLOCK_THRESHOLD)
        grid.addWidget(self.spin_block, 0, 1)

        grid.addWidget(QLabel("可疑提示阈值（评分 ≥ 此值仅提示）"), 1, 0)
        self.spin_warn = QSpinBox()
        self.spin_warn.setRange(1, 100)
        self.spin_warn.setValue(settings.WARN_THRESHOLD)
        grid.addWidget(self.spin_warn, 1, 1)

        self.cb_blocklist = QCheckBox("启用黑名单拦截")
        self.cb_blocklist.setChecked(settings.ENABLE_BLOCKLIST)
        grid.addWidget(self.cb_blocklist, 2, 0, 1, 2)

        self.cb_heuristic = QCheckBox("启用启发式规则（仿冒/高风险域名/IP 直连等）")
        self.cb_heuristic.setChecked(settings.ENABLE_HEURISTIC)
        grid.addWidget(self.cb_heuristic, 3, 0, 1, 2)

        self.cb_dlshield = QCheckBox("启用下载检疫（先隔离扫描再放行）")
        self.cb_dlshield.setChecked(settings.ENABLE_DOWNLOAD_SHIELD)
        grid.addWidget(self.cb_dlshield, 4, 0, 1, 2)

        self.cb_blkexe = QCheckBox("默认阻止可执行/脚本文件下载")
        self.cb_blkexe.setChecked(settings.BLOCK_EXECUTABLE_DOWNLOAD)
        grid.addWidget(self.cb_blkexe, 5, 0, 1, 2)

        tip = QLabel("阈值与开关保存后立即生效；黑/白名单保存后自动热加载。\n"
                     "提示：危险拦截阈值必须高于可疑提示阈值。")
        tip.setWordWrap(True)
        tip.setStyleSheet("color:#667;font-size:12px;")
        grid.addWidget(tip, 6, 0, 1, 2)
        grid.setColumnStretch(1, 1)
        return w

    # ---- 保存 ----
    def _save(self):
        if not self.tab_block.save() or not self.tab_trust.save():
            return

        block = self.spin_block.value()
        warn = self.spin_warn.value()
        if warn >= block:
            QMessageBox.warning(self, "参数错误",
                                "可疑提示阈值必须小于危险拦截阈值。")
            return

        # 更新内存配置（立即生效）
        settings.BLOCK_THRESHOLD = block
        settings.WARN_THRESHOLD = warn
        settings.ENABLE_BLOCKLIST = self.cb_blocklist.isChecked()
        settings.ENABLE_HEURISTIC = self.cb_heuristic.isChecked()
        settings.ENABLE_DOWNLOAD_SHIELD = self.cb_dlshield.isChecked()
        settings.BLOCK_EXECUTABLE_DOWNLOAD = self.cb_blkexe.isChecked()

        # 持久化
        try:
            import os
            os.makedirs(settings.DATA_DIR, exist_ok=True)
            with open(settings.USER_CONFIG_FILE, "w", encoding="utf-8") as f:
                json.dump({
                    "block_threshold": block,
                    "warn_threshold": warn,
                    "enable_blocklist": settings.ENABLE_BLOCKLIST,
                    "enable_heuristic": settings.ENABLE_HEURISTIC,
                    "enable_download_shield": settings.ENABLE_DOWNLOAD_SHIELD,
                    "block_executable_download": settings.BLOCK_EXECUTABLE_DOWNLOAD,
                }, f, ensure_ascii=False, indent=2)
        except OSError as e:
            QMessageBox.critical(self, "保存失败",
                                 f"写入 {settings.USER_CONFIG_FILE} 失败：{e}")
            return

        # 规则热加载
        self.detector.reload()
        self.accept()
