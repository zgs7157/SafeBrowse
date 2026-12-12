# -*- coding: utf-8 -*-
"""
用户脚本库（内置油猴兼容引擎，v1.8.2）

不装 Tampermonkey：.user.js 由 SafeBrowse 自己解析、自己匹配、自己注入，
GM_* 常用 API 由引擎提供，点「应用」后立刻生效（已开页面刷新即可）。
"""
import json
import os

from PySide6.QtCore import QUrl, Qt
from PySide6.QtWidgets import (QCheckBox, QDialog, QFileDialog, QHBoxLayout, QLabel,
                               QMessageBox, QPushButton, QScrollArea, QTextEdit,
                               QVBoxLayout, QWidget)

from browser import userscripts

GREASYFORK = "https://greasyfork.org/zh-CN/scripts"


class UserScriptDialog(QDialog):

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("用户脚本")
        self.resize(820, 660)
        self._checks = {}
        self._just_imported = None
        self._box = None

        lay = QVBoxLayout(self)

        head = QLabel("用户脚本（油猴兼容）")
        head.setStyleSheet("font-size:16px;font-weight:600;")
        lay.addWidget(head)

        note = QLabel(
            "不用去 Edge 商店装油猴：脚本由 SafeBrowse 自己按 @match/@include 匹配、"
            "在 document-start 注入页面，GM_setValue / GM_addStyle / GM_xmlhttpRequest 等常用 API 由引擎提供。\n"
            "装法有三种：点「导入 .user.js…」选文件；直接把 .user.js 拷进安装目录的 data\\userscripts；"
            "或者在网页上点脚本的「安装此脚本」，下载会被自动接管成安装。\n"
            "不支持的：@require / @resource 外部依赖、GM 存储跨站点共享（按域名隔离）、@run-at context-menu。")
        note.setWordWrap(True)
        note.setStyleSheet("color:#555;font-size:12px;")
        lay.addWidget(note)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        inner = QWidget()
        outer = QVBoxLayout(inner)
        outer.setSpacing(8)
        self._box = QVBoxLayout()
        self._box.setSpacing(8)
        holder = QWidget()
        holder.setLayout(self._box)
        outer.addWidget(holder)
        outer.addStretch(1)
        scroll.setWidget(inner)
        lay.addWidget(scroll, 1)

        bottom = QHBoxLayout()
        btn_import = QPushButton("导入 .user.js…")
        btn_import.clicked.connect(self._import_files)
        bottom.addWidget(btn_import)
        btn_home = QPushButton("打开 GreasyFork")
        btn_home.clicked.connect(self._open_greasyfork)
        bottom.addWidget(btn_home)
        btn_err = QPushButton("查看运行错误")
        btn_err.setToolTip("读取当前页面里用户脚本抛出的异常")
        btn_err.clicked.connect(self._show_errors)
        bottom.addWidget(btn_err)
        bottom.addStretch(1)
        btn_cancel = QPushButton("取消")
        btn_cancel.clicked.connect(self.reject)
        bottom.addWidget(btn_cancel)
        btn_ok = QPushButton("应用")
        btn_ok.setDefault(True)
        btn_ok.clicked.connect(self.accept)
        bottom.addWidget(btn_ok)
        lay.addLayout(bottom)

        self._refresh()

    # ---------- 小工具 ----------
    @staticmethod
    def _line():
        w = QWidget()
        w.setFixedHeight(1)
        w.setStyleSheet("background:#e3e6ea;")
        return w

    def _refresh(self):
        lay = self._box
        while lay.count():
            item = lay.takeAt(0)
            w = item.widget()
            if w is not None:
                w.deleteLater()
        self._checks = {}

        items = userscripts.list_scripts()
        if not items:
            tip = QLabel("还没有用户脚本。点左下角「导入 .user.js…」，或去 GreasyFork 点脚本的"
                         "「安装此脚本」——下载会被接管成安装。")
            tip.setWordWrap(True)
            tip.setStyleSheet("color:#888;font-size:12px;padding:8px 6px;")
            lay.addWidget(tip)
            return

        for it in items:
            row = QWidget()
            rl = QHBoxLayout(row)
            rl.setContentsMargins(6, 6, 6, 6)

            cb = QCheckBox()
            cb.setChecked(it["enabled"] or it["id"] == self._just_imported)
            self._checks[it["id"]] = cb
            rl.addWidget(cb, 0, Qt.AlignTop)

            col = QVBoxLayout()
            name = QLabel(f"{it['name']}  v{it['version']}")
            name.setStyleSheet("font-size:13px;font-weight:600;")
            col.addWidget(name)

            if it["desc"]:
                desc = QLabel(it["desc"])
                desc.setWordWrap(True)
                desc.setStyleSheet("color:#444;font-size:12px;")
                col.addWidget(desc)

            pats = it["raw_matches"][:3]
            run_label = {"start": "document-start", "end": "document-end",
                         "idle": "document-idle"}.get(it["run"], it["run"])
            info = f"● 匹配 {len(it['matches'])} 条规则 · {run_label}"
            if pats:
                info += " · " + "、".join(pats)
                if len(it["raw_matches"]) > 3:
                    info += f" 等 {len(it['raw_matches'])} 条"
            if it["require"]:
                info += " · ⚠ 含 @require，外部依赖不会加载"
            badge = QLabel(info)
            badge.setWordWrap(True)
            color = "#b8781a" if it["require"] else "#1f8f4e"
            badge.setStyleSheet(f"color:{color};font-size:11px;")
            col.addWidget(badge)
            rl.addLayout(col, 1)

            btn_del = QPushButton("删除")
            btn_del.setFixedWidth(64)
            btn_del.clicked.connect(lambda _c=False, sid=it["id"], nm=it["name"]:
                                    self._remove(sid, nm))
            rl.addWidget(btn_del, 0, Qt.AlignTop)

            lay.addWidget(row)
            lay.addWidget(self._line())

    # ---------- 动作 ----------
    def _import_files(self):
        paths, _f = QFileDialog.getOpenFileNames(
            self, "选择用户脚本", "",
            "用户脚本 (*.user.js *.js);;所有文件 (*.*)")
        if not paths:
            return
        ok, failed = [], []
        for p in paths:
            res = userscripts.import_file(p)
            (ok if res.get("ok") else failed).append(res if res.get("ok") else
                                                     f"{os.path.basename(p)}：{res.get('error')}")
        if ok:
            first = ok[-1]
            detail = f"{first['name']}  v{first['version']}\n匹配规则 {first['matches']} 条"
            if first.get("require"):
                detail += "\n\n⚠ 这个脚本声明了 @require，外部依赖不会加载，可能需要作者提供内联版。"
            QMessageBox.information(
                self, "导入完成",
                (f"已导入 {len(ok)} 个脚本。\n\n" if len(ok) > 1 else "") + detail +
                "\n\n勾选后点「应用」即可启用。")
            self._just_imported = first["id"]
        if failed:
            QMessageBox.warning(self, "部分导入失败", "\n".join(str(x) for x in failed))
        self._refresh()

    def _remove(self, sid, name):
        if QMessageBox.question(self, "删除用户脚本",
                                f"确定删除「{name}」？文件会从 data\\userscripts 移除。"
                                ) != QMessageBox.Yes:
            return
        userscripts.remove(sid)
        self._refresh()

    def _open_greasyfork(self):
        w = self.parent()
        if w is not None and hasattr(w, "_add_tab"):
            w._add_tab(QUrl(GREASYFORK))
            self.accept()

    def _show_errors(self):
        w = self.parent()
        view = w.current_view() if w is not None and hasattr(w, "current_view") else None
        if view is None:
            return
        box = QTextEdit(self)
        box.setReadOnly(True)
        box.resize(640, 360)
        box.setWindowTitle("用户脚本运行错误")
        box.setPlainText("正在读取当前页面…")
        box.show()

        def done(value):
            try:
                data = json.loads(value) if isinstance(value, str) else (value or [])
            except ValueError:
                data = [value]
            if not isinstance(data, list):
                data = [str(data)]
            if not data:
                box.setPlainText("当前页面没有用户脚本报错。\n\n"
                                 "如果脚本压根没跑：确认它已勾选启用、@match 覆盖了这个网址、"
                                 "浏览器里刷新过页面。")
            else:
                box.setPlainText("\n".join(str(x) for x in data))
        try:
            view.run_javascript("JSON.stringify(window.__sbxUserScriptErrors||[])", done)
        except Exception:
            try:
                view.page().runJavaScript("JSON.stringify(window.__sbxUserScriptErrors||[])", done)
            except Exception:  # noqa: BLE001
                box.setPlainText("拿不到页面上下文，换到普通网页再试。")

    def enabled_ids(self):
        return [sid for sid, cb in self._checks.items() if cb.isChecked()]