# -*- coding: utf-8 -*-
"""
网盘提取结果面板

上半区：抓到的文件直链列表（文件名 + 链接，可复制 / 新标签打开）
下半区：当前域 cookie（只读，可复制 / 导出成本地文本）

纯本机展示：不向任何远端发送 cookie 或直链。
"""
import os
import time

from PySide6.QtWidgets import (QApplication, QDialog, QHBoxLayout, QLabel,
                               QMessageBox, QPlainTextEdit, QPushButton,
                               QTableWidget, QTableWidgetItem, QVBoxLayout,
                               QAbstractItemView)
from PySide6.QtGui import QClipboard

from browser import settings


class NetDiskDialog(QDialog):

    def __init__(self, host: str, links: list, cookie_str: str, parent=None):
        super().__init__(parent)
        self.host = host or ""
        self.links = links or []
        self.setWindowTitle(f"网盘提取 - {self.host or '当前页面'}")
        self.resize(860, 620)

        lay = QVBoxLayout(self)

        head = QLabel("抓到的下载直链")
        head.setStyleSheet("font-size:14px;font-weight:600;")
        lay.addWidget(head)

        # 直链表
        self.table = QTableWidget(0, 2)
        self.table.setHorizontalHeaderLabels(["文件", "直链"])
        self.table.setColumnWidth(0, 220)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        for it in self.links:
            self._add_row(it.get("name", ""), it.get("url", ""))
        lay.addWidget(self.table, 2)

        # 链接操作按钮
        link_bar = QHBoxLayout()
        btn_copy_sel = QPushButton("复制选中链接")
        btn_copy_sel.clicked.connect(self._copy_selected)
        btn_open = QPushButton("在新标签打开选中链接")
        btn_open.clicked.connect(self._open_selected)
        btn_copy_all = QPushButton("复制全部直链")
        btn_copy_all.clicked.connect(self._copy_all)
        link_bar.addWidget(btn_copy_sel)
        link_bar.addWidget(btn_open)
        link_bar.addWidget(btn_copy_all)
        link_bar.addStretch(1)
        lay.addLayout(link_bar)

        # cookie 区
        ck_head = QLabel("当前会话 Cookie")
        ck_head.setStyleSheet("font-size:14px;font-weight:600;margin-top:8px;")
        lay.addWidget(ck_head)

        self.cookie_edit = QPlainTextEdit()
        self.cookie_edit.setReadOnly(True)
        self.cookie_edit.setPlainText(cookie_str or "")
        self.cookie_edit.setPlaceholderText("未取到当前域 Cookie")
        lay.addWidget(self.cookie_edit, 1)

        warn = QLabel("Cookie 是登录凭据，仅在本机展示 / 复制 / 导出，请勿粘贴到不可信站点或外发。")
        warn.setStyleSheet("color:#b8781a;font-size:11px;")
        lay.addWidget(warn)

        # 底部
        bottom = QHBoxLayout()
        btn_copy_ck = QPushButton("复制 Cookie")
        btn_copy_ck.clicked.connect(self._copy_cookie)
        btn_export = QPushButton("导出 Cookie 文本…")
        btn_export.clicked.connect(self._export_cookie)
        bottom.addWidget(btn_copy_ck)
        bottom.addWidget(btn_export)
        bottom.addStretch(1)
        btn_close = QPushButton("关闭")
        btn_close.setDefault(True)
        btn_close.clicked.connect(self.accept)
        bottom.addWidget(btn_close)
        lay.addLayout(bottom)

    # ---------- 表格 ----------
    def _add_row(self, name, url):
        row = self.table.rowCount()
        self.table.insertRow(row)
        self.table.setItem(row, 0, QTableWidgetItem(name))
        self.table.setItem(row, 1, QTableWidgetItem(url))

    def _selected_url(self):
        row = self.table.currentRow()
        if row < 0:
            return None
        item = self.table.item(row, 1)
        return item.text() if item else None

    def _copy_selected(self):
        u = self._selected_url()
        if not u:
            QMessageBox.information(self, "提示", "请先在列表里选中一条链接")
            return
        QApplication.clipboard().setText(u, QClipboard.Clipboard)
        self._toast("已复制选中链接")

    def _open_selected(self):
        u = self._selected_url()
        if not u:
            QMessageBox.information(self, "提示", "请先在列表里选中一条链接")
            return
        w = self.parent()
        if w is not None and hasattr(w, "_add_tab"):
            from PySide6.QtCore import QUrl
            w._add_tab(QUrl(u))

    def _copy_all(self):
        urls = [it.get("url", "") for it in self.links if it.get("url")]
        if not urls:
            QMessageBox.information(self, "提示", "当前没有可复制的直链")
            return
        QApplication.clipboard().setText("\n".join(urls), QClipboard.Clipboard)
        self._toast(f"已复制 {len(urls)} 条直链")

    # ---------- cookie ----------
    def _cookie_text(self):
        return self.cookie_edit.toPlainText().strip()

    def _copy_cookie(self):
        ck = self._cookie_text()
        if not ck:
            QMessageBox.information(self, "提示", "当前没有可复制的 Cookie")
            return
        QApplication.clipboard().setText(ck, QClipboard.Clipboard)
        self._toast("已复制 Cookie")

    def _export_cookie(self):
        ck = self._cookie_text()
        if not ck:
            QMessageBox.information(self, "提示", "当前没有可导出的 Cookie")
            return
        try:
            os.makedirs(settings.DOWNLOADS_DIR, exist_ok=True)
            stamp = time.strftime("%Y%m%d_%H%M%S")
            safe = "".join(c if c.isalnum() else "_" for c in (self.host or "disk"))[:40]
            path = os.path.join(settings.DOWNLOADS_DIR, f"netdisk_cookie_{safe}_{stamp}.txt")
            with open(path, "w", encoding="utf-8") as f:
                f.write(f"# SafeBrowse 网盘提取 - {self.host}\n")
                f.write(f"# 导出时间 {time.strftime('%Y-%m-%d %H:%M:%S')}\n\n")
                f.write(ck + "\n")
            QMessageBox.information(self, "导出完成", f"Cookie 已保存到：\n{path}")
        except OSError as e:
            QMessageBox.warning(self, "导出失败", f"写文件失败：{e}")

    def _toast(self, msg):
        # 复制类操作静默完成，不打断用户
        pass
