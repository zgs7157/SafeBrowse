# -*- coding: utf-8 -*-
"""
扩展库对话框

两块：
  1. 内置扩展（原生注入实现，对标 Edge 商店同类）
  2. 已导入的扩展包（扩展搬运器：.crx / .zip / 文件夹，把 content_scripts 搬进注入管道）
"""
import os

from PySide6.QtCore import QUrl, Qt
from PySide6.QtWidgets import (QCheckBox, QDialog, QFileDialog, QHBoxLayout, QLabel,
                               QMessageBox, QPushButton, QScrollArea, QVBoxLayout, QWidget)

from browser import extensions, porter, settings, wv2

# 新内核（WebView2）能把扩展包当原生扩展加载，后台 service worker 也在；
# 旧内核只搬 content_scripts，才需要提示「部分能力不可用」。
NATIVE_EXT = wv2.available()

VERDICT_STYLE = {
    "ok": ("#1f8f4e", "可完整搬运"),
    "partial": ("#b8781a", "部分能力不可用"),
    "broken": ("#c0392b", "缺文件，无法注入"),
    "unsupported": ("#c0392b", "不支持搬运"),
}

NATIVE_STYLE = ("#1f8f4e", "原生扩展，含后台服务与完整 API")

if NATIVE_EXT:
    VERDICT_STYLE = {k: NATIVE_STYLE for k in VERDICT_STYLE}


class ExtensionDialog(QDialog):

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("扩展库")
        self.resize(800, 640)
        self._checks = {}
        self._porter_checks = {}
        self._just_imported = None
        self._porter_box = None
        self._porter_layout = None

        lay = QVBoxLayout(self)

        head = QLabel("扩展库")
        head.setStyleSheet("font-size:16px;font-weight:600;")
        lay.addWidget(head)

        note = QLabel(
            ("内置扩展用脚本注入实现，功能对标 Edge 商店同类扩展。\n"
             "下方「已导入的扩展包」会作为原生扩展加载进 WebView2 内核：content script、"
             "后台 service worker、chrome.storage 等 API 都有宿主，行为与 Edge 里装扩展基本一致；"
             "差别只在没有工具栏图标和弹窗——依赖弹窗交互的扩展需要它自己在页面里给入口。\n"
             "点「浏览 Edge 加载项商店」进去后，每张扩展卡片和详情页上会多一个「下载并导入」"
             "按钮，点一下就直接取包并导入，不用手动找文件。")
            if NATIVE_EXT else
            ("内置扩展用 QtWebEngine 原生脚本注入实现，功能对标 Edge 商店同类扩展。\n"
             "下方「已导入的扩展包」是扩展搬运器：读取商店扩展包里的 content_scripts，"
             "接进本项目自己的注入管道，因此不依赖那个装得上却不会执行的内核扩展系统。\n"
             "点「浏览 Edge 加载项商店」进去后，每张扩展卡片和详情页上会多一个「下载并导入」"
             "按钮，点一下就直接取包并导入，不用手动找文件。"))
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
            rows.addWidget(self._line())

        # ---------- 搬运的扩展包 ----------
        sec = QLabel("已导入的扩展包")
        sec.setStyleSheet("font-size:14px;font-weight:600;margin-top:10px;")
        rows.addWidget(sec)

        self._porter_box = QVBoxLayout()
        self._porter_box.setSpacing(8)
        holder = QWidget()
        holder.setLayout(self._porter_box)
        rows.addWidget(holder)

        rows.addStretch(1)
        self._scroll = scroll
        scroll.setWidget(inner)
        lay.addWidget(scroll, 1)

        bottom = QHBoxLayout()
        btn_import = QPushButton("导入扩展包…")
        btn_import.clicked.connect(self._import_package)
        bottom.addWidget(btn_import)
        btn_store = QPushButton("浏览 Edge 加载项商店")
        btn_store.clicked.connect(self._open_store)
        bottom.addWidget(btn_store)
        btn_us = QPushButton("🐒 用户脚本（油猴兼容）")
        btn_us.setToolTip("导入 .user.js，由 SafeBrowse 自己注入，不用装油猴扩展")
        btn_us.clicked.connect(self._open_userscripts)
        bottom.addWidget(btn_us)
        bottom.addStretch(1)
        btn_cancel = QPushButton("取消")
        btn_cancel.clicked.connect(self.reject)
        bottom.addWidget(btn_cancel)
        btn_ok = QPushButton("应用")
        btn_ok.setDefault(True)
        btn_ok.clicked.connect(self.accept)
        bottom.addWidget(btn_ok)
        lay.addLayout(bottom)

        self._refresh_porter()

    # ---------- 小工具 ----------
    @staticmethod
    def _line():
        w = QWidget()
        w.setFixedHeight(1)
        w.setStyleSheet("background:#e3e6ea;")
        return w

    def _refresh_porter(self):
        lay = self._porter_box
        while lay.count():
            item = lay.takeAt(0)
            w = item.widget()
            if w is not None:
                w.deleteLater()
        self._porter_checks = {}

        items = porter.list_installed()
        if not items:
            tip = QLabel("还没有导入扩展包。点左下角「导入扩展包…」选 .crx / .zip / 解压后的文件夹。")
            tip.setWordWrap(True)
            tip.setStyleSheet("color:#888;font-size:12px;padding:8px 6px;")
            lay.addWidget(tip)
            return

        for it in items:
            row = QWidget()
            rl = QHBoxLayout(row)
            rl.setContentsMargins(6, 6, 6, 6)

            cb = QCheckBox()
            cb.setChecked(it["id"] in settings.ENABLED_PORTER_EXTS or it["id"] == self._just_imported)
            self._porter_checks[it["id"]] = cb
            rl.addWidget(cb, 0, Qt.AlignTop)

            col = QVBoxLayout()
            name = QLabel(f"{it['name']}  v{it['version']}")
            name.setStyleSheet("font-size:13px;font-weight:600;")
            col.addWidget(name)

            color, label = VERDICT_STYLE.get(it["verdict"], ("#666", it["verdict"]))
            badge_text = f"● {label}" if NATIVE_EXT else f"● {label} — {it['why']}"
            badge = QLabel(badge_text)
            badge.setWordWrap(True)
            badge.setStyleSheet(f"color:{color};font-size:11px;")
            col.addWidget(badge)
            rl.addLayout(col, 1)

            btn_del = QPushButton("删除")
            btn_del.setFixedWidth(64)
            btn_del.clicked.connect(lambda _c=False, eid=it["id"]: self._remove(eid))
            rl.addWidget(btn_del, 0, Qt.AlignTop)

            lay.addWidget(row)
            lay.addWidget(self._line())

    # ---------- 动作 ----------
    def _import_package(self):
        path, _f = QFileDialog.getOpenFileName(
            self, "选择扩展包", "",
            "Chromium 扩展包 (*.crx *.zip);;所有文件 (*.*)")
        if not path:
            return
        res = porter.import_package(path)
        if not res.get("ok"):
            QMessageBox.warning(self, "导入失败", str(res.get("error") or "未知错误"))
            return
        color, label = VERDICT_STYLE.get(res["verdict"], ("#666", res["verdict"]))
        detail = ("将作为原生扩展加载：页面脚本、后台 service worker、存储等 API 都可用。"
                  if NATIVE_EXT else f"判定：{label}\n{res['why']}")
        QMessageBox.information(
            self, "导入完成",
            f"{res['name']}  v{res.get('version', '?')}\n\n"
            f"{detail}\n\n"
            "勾选后点「应用」即可启用。")
        # 只勾选，不改状态：点「应用」才真正启用
        self._just_imported = res["id"]
        self._refresh_porter()

    def _remove(self, ext_id):
        if QMessageBox.question(self, "删除扩展",
                                "确定删除这个扩展包？文件会从本地目录移除。") != QMessageBox.Yes:
            return
        name = ""
        for it in porter.list_installed():
            if it["id"] == ext_id:
                name = it["name"]
                break
        porter.remove_extension(ext_id)
        if ext_id in settings.ENABLED_PORTER_EXTS:
            settings.ENABLED_PORTER_EXTS = [x for x in settings.ENABLED_PORTER_EXTS if x != ext_id]
        w = self.parent()
        if w is not None and hasattr(w, "_wv2_remove_extension_by_name"):
            w._wv2_remove_extension_by_name(name)
        self._refresh_porter()

    def enabled_ids(self):
        return [eid for eid, cb in self._checks.items() if cb.isChecked()]

    def porter_enabled_ids(self):
        return [eid for eid, cb in self._porter_checks.items() if cb.isChecked()]

    def _run_action(self, ext_id):
        w = self.parent()
        if w is None or not hasattr(w, "_run_extension_action"):
            return
        w._run_extension_action(ext_id)

    def _open_store(self):
        w = self.parent()
        if w is None or not hasattr(w, "_add_tab"):
            return
        w._add_tab(QUrl("https://microsoftedge.microsoft.com/addons/?hl=zh-CN"))
        self.accept()

    def _open_userscripts(self):
        w = self.parent()
        if w is None or not hasattr(w, "_open_userscripts"):
            return
        self.accept()
        w._open_userscripts()


