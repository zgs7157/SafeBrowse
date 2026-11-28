# -*- coding: utf-8 -*-
"""
扩展库对话框：内置扩展开关（广告拦截 / 深色模式 / 护眼 / 阅读模式 / 截图 / 划词翻译）
说明里如实标明：Edge 的 .crx 扩展在本内核里能安装但脚本不执行，故用原生注入等价实现。
"""
from PySide6.QtCore import QUrl, Qt
from PySide6.QtWidgets import (QCheckBox, QDialog, QHBoxLayout, QLabel, QPushButton,
                               QScrollArea, QVBoxLayout, QWidget)

from browser import extensions, settings


class ExtensionDialog(QDialog):

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("扩展库")
        self.resize(760, 580)
        self._checks = {}

        lay = QVBoxLayout(self)

        head = QLabel("扩展库")
        head.setStyleSheet("font-size:16px;font-weight:600;")
        lay.addWidget(head)

        note = QLabel(
            "以下扩展用 QtWebEngine 原生脚本注入实现，功能对标 Edge 加载项商店里的同类扩展。"
            "勾选后立即作用于已打开的标签页，新开的页面也自动带上。\n"
            "内核限制：Edge / Chrome 的 .crx 扩展包虽然能安装并启用，但 content script "
            "不会执行（已实测验证），所以扩展库采用内置注入实现，不依赖外部扩展包。")
        note.setWordWrap(True)
        note.setStyleSheet("color:#555;font-size:12px;")
        lay.addWidget(note)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        inner = QWidget()
        rows = QVBoxLayout(inner)
        rows.setSpacing(10)

        for ext in extensions.EXTENSIONS:
            row = QWidget()
            row_lay = QHBoxLayout(row)
            row_lay.setContentsMargins(6, 8, 6, 8)

            if ext["kind"] == "style":
                cb = QCheckBox()
                cb.setChecked(ext["id"] in settings.ENABLED_EXTENSIONS)
                self._checks[ext["id"]] = cb
                row_lay.addWidget(cb, 0, Qt.AlignTop)
            else:
                pad = QLabel("")
                pad.setFixedWidth(18)
                row_lay.addWidget(pad, 0, Qt.AlignTop)

            text_col = QVBoxLayout()
            title = QLabel(ext["name"])
            title.setStyleSheet("font-size:14px;font-weight:600;")
            text_col.addWidget(title)
            ref = QLabel(ext["ref"])
            ref.setStyleSheet("color:#2e9e63;font-size:11px;")
            text_col.addWidget(ref)
            desc = QLabel(ext["desc"])
            desc.setWordWrap(True)
            desc.setStyleSheet("color:#444;font-size:12px;")
            text_col.addWidget(desc)
            row_lay.addLayout(text_col, 1)

            if ext["kind"] == "action":
                btn = QPushButton("执行")
                btn.setFixedWidth(72)
                btn.clicked.connect(
                    lambda _checked=False, eid=ext["id"]: self._run_action(eid))
                row_lay.addWidget(btn, 0, Qt.AlignTop)

            rows.addWidget(row)

            line = QWidget()
            line.setFixedHeight(1)
            line.setStyleSheet("background:#e3e6ea;")
            rows.addWidget(line)

        rows.addStretch(1)
        scroll.setWidget(inner)
        lay.addWidget(scroll, 1)

        bottom = QHBoxLayout()
        btn_store = QPushButton("浏览 Edge 加载项商店")
        btn_store.clicked.connect(self._open_store)
        bottom.addWidget(btn_store)
        bottom.addStretch(1)
        btn_cancel = QPushButton("取消")
        btn_cancel.clicked.connect(self.reject)
        bottom.addWidget(btn_cancel)
        btn_ok = QPushButton("应用")
        btn_ok.setDefault(True)
        btn_ok.clicked.connect(self.accept)
        bottom.addWidget(btn_ok)
        lay.addLayout(bottom)

    def enabled_ids(self):
        """当前勾选的扩展 id 列表（action 类不计入）"""
        return [eid for eid, cb in self._checks.items() if cb.isChecked()]

    def _run_action(self, ext_id):
        w = self.parent()
        if w is None or not hasattr(w, "_run_extension_action"):
            return
        w._run_extension_action(ext_id)

    def _open_store(self):
        w = self.parent()
        if w is None or not hasattr(w, "_add_tab"):
            return
        w._add_tab(QUrl("https://microsoftedge.microsoft.com/addons/"))
        self.accept()
