# -*- coding: utf-8 -*-
r"""
设置对话框：黑名单/白名单编辑、威胁阈值、防护开关、通用与浏览控制
所有修改保存后立即热加载并持久化到 data\config.json
"""
import json
import re

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QApplication, QCheckBox, QComboBox, QDialog,
                               QFileDialog, QFrame, QGridLayout, QHBoxLayout,
                               QLabel, QLineEdit, QListWidget, QMessageBox,
                               QPushButton, QScrollArea, QSpinBox, QTabWidget,
                               QVBoxLayout, QWidget)

from browser import settings

# 内置搜索引擎（模板中 {q} 会被替换为关键词）
_SEARCH_ENGINES = [
    ("必应（Bing）", "https://www.bing.com/search?q={q}"),
    ("百度", "https://www.baidu.com/s?wd={q}"),
    ("Google", "https://www.google.com/search?q={q}"),
]
_ZOOM_OPTIONS = [("100%", 1.0), ("110%", 1.1), ("125%", 1.25),
                 ("150%", 1.5), ("175%", 1.75)]
_PERF_OPTIONS = [
    ("画质优先（保留动画、模糊与 WebGL）", "quality"),
    ("平衡（推荐，默认）", "balanced"),
    ("流畅优先（关动画/模糊/WebGL，视频站卡顿时用）", "smooth"),
]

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
        self.resize(680, 560)

        lay = QVBoxLayout(self)

        tabs = QTabWidget()
        self.tab_block = _ListTab(
            settings.BLOCKLIST_FILE, "黑名单",
            "黑名单域名会被直接拦截（支持子域匹配）。内置了 Google 官方恶意测试域，"
            "可自行增删。每行一个，支持 # 注释。")
        self.tab_trust = _ListTab(
            settings.TRUSTED_FILE, "白名单",
            "白名单站点会跳过启发式低置信检查（高置信危险仍会拦截）。每行一个。")
        # 每页套一层滚动区：内容再长也只在页内滚，对话框本身不跟着长高，
        # 底部的「保存 / 取消」始终留在屏幕内（之前被长页面顶到任务栏下面去了）
        pages = [
            (self.tab_block, "黑名单"),
            (self.tab_trust, "白名单"),
            (self._build_params_tab(), "防护参数"),
            (self._build_intel_tab(), "威胁情报"),
            (self._build_control_tab(), "内容管控"),
            (self._build_general_tab(), "通用"),
            (self._build_browse_tab(), "浏览控制"),
        ]
        for page, title in pages:
            sc = QScrollArea()
            sc.setWidgetResizable(True)
            sc.setFrameShape(QFrame.NoFrame)
            sc.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
            sc.setWidget(page)
            tabs.addTab(sc, title)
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

        # 按屏幕可用区域（扣掉任务栏）收住高度，按钮不会被挤出屏幕
        scr = QApplication.primaryScreen()
        if scr:
            avail = scr.availableGeometry()
            self.resize(min(700, max(560, avail.width() - 80)),
                        min(620, max(420, avail.height() - 80)))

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

        # 内置广告拦截（v1.8.6）：规则包在 data\adrules\，网络层直接拦请求
        self.cb_adblock = QCheckBox(
            "内置广告拦截（网络层 · AdGuard/EasyList 规则，连追踪脚本和弹窗一起掐）")
        self.cb_adblock.setChecked(getattr(settings, "ENABLE_ADBLOCK_NET", True))

        heur_box = QVBoxLayout()
        heur_box.setContentsMargins(0, 0, 0, 0)
        heur_box.setSpacing(4)
        heur_box.addWidget(self.cb_heuristic)
        heur_box.addWidget(self.cb_adblock)
        heur_wrap = QWidget()
        heur_wrap.setLayout(heur_box)
        grid.addWidget(heur_wrap, 3, 0, 1, 2)

        self.cb_dlshield = QCheckBox("启用下载检疫（先隔离扫描再放行）")
        self.cb_dlshield.setChecked(settings.ENABLE_DOWNLOAD_SHIELD)
        grid.addWidget(self.cb_dlshield, 4, 0, 1, 2)

        self.cb_exe_qonly = QCheckBox(
            "安装包（exe/msi）只隔离扫描，不直接拒（推荐）")
        self.cb_exe_qonly.setChecked(
            getattr(settings, "EXE_QUARANTINE_ONLY", True))

        self.cb_blkexe = QCheckBox("默认阻止脚本文件下载（bat/vbs/ps1 等）")
        self.cb_blkexe.setChecked(settings.BLOCK_EXECUTABLE_DOWNLOAD)

        # 下载来源闸门（v1.6.11）：站本身有问题，它下发的文件一个都别放
        self.cb_dlsrc = QCheckBox(
            "连下载来源站点一起判定（黑名单/色情/赌博站下发的文件一律拦）")
        self.cb_dlsrc.setChecked(
            getattr(settings, "ENABLE_DOWNLOAD_SOURCE_GATE", True))

        dl_box = QVBoxLayout()
        dl_box.setContentsMargins(0, 0, 0, 0)
        dl_box.setSpacing(4)
        dl_box.addWidget(self.cb_exe_qonly)
        dl_box.addWidget(self.cb_blkexe)
        dl_box.addWidget(self.cb_dlsrc)
        dl_wrap = QWidget()
        dl_wrap.setLayout(dl_box)
        grid.addWidget(dl_wrap, 5, 0, 1, 2)

        # —— 熔断后自动全盘查杀（v1.6.8） ——
        sep = QLabel("")
        sep.setFixedHeight(1)
        sep.setStyleSheet("background:#e3e7eb;margin:10px 0 4px 0;")
        grid.addWidget(sep, 6, 0, 1, 2)

        self.cb_av_scan = QCheckBox(
            "熔断后自动让杀软全盘扫描（浏览器异常终止时触发）")
        self.cb_av_scan.setChecked(
            getattr(settings, "ENABLE_AV_SCAN_ON_EMERGENCY", True))
        grid.addWidget(self.cb_av_scan, 7, 0, 1, 2)

        arow = QHBoxLayout()
        arow.addWidget(QLabel("扫描类型"))
        self.combo_av_type = QComboBox()
        self.combo_av_type.addItem("全盘扫描（慢，覆盖整机）", "full")
        self.combo_av_type.addItem("快速扫描（只扫常见感染位置）", "quick")
        ai = self.combo_av_type.findData(getattr(settings, "AV_SCAN_TYPE", "full"))
        self.combo_av_type.setCurrentIndex(max(0, ai))
        arow.addWidget(self.combo_av_type, 1)
        grid.addLayout(arow, 8, 0, 1, 2)

        self.edit_av_cmd = QLineEdit(getattr(settings, "AV_SCAN_CMD", ""))
        self.edit_av_cmd.setPlaceholderText(
            "留空走 Windows Defender；第三方杀软填命令行，{scan_type} 会被替换")
        grid.addWidget(self.edit_av_cmd, 9, 0, 1, 2)

        srow = QHBoxLayout()
        self.lbl_av_state = QLabel("检测中…")
        self.lbl_av_state.setStyleSheet("color:#2e9e63;font-size:12px;")
        self.lbl_av_state.setWordWrap(True)
        self.lbl_av_state.setMinimumWidth(320)
        srow.addWidget(self.lbl_av_state, 1)
        btn_scan = QPushButton("立即全盘扫描")
        btn_scan.clicked.connect(self._scan_now)
        srow.addWidget(btn_scan)
        grid.addLayout(srow, 10, 0, 1, 2)
        self._refresh_av_state()

        sep2 = QLabel("")
        sep2.setFixedHeight(1)
        sep2.setStyleSheet("background:#e3e7eb;margin:10px 0 4px 0;")
        grid.addWidget(sep2, 11, 0, 1, 2)

        # —— 内置急救箱（v1.7.0） ——
        self.cb_rescue = QCheckBox(
            "内置急救箱（一个杀软都没有时，用内置扫描兜底 + 拉起 360 急救箱）")
        self.cb_rescue.setChecked(
            getattr(settings, "ENABLE_RESCUE_BOX", True))
        grid.addWidget(self.cb_rescue, 12, 0, 1, 2)

        rrow = QHBoxLayout()
        self.lbl_rescue_state = QLabel("检测中…")
        self.lbl_rescue_state.setWordWrap(True)
        self.lbl_rescue_state.setMinimumWidth(320)
        rrow.addWidget(self.lbl_rescue_state, 1)
        btn_rescue = QPushButton("立即急救扫描")
        btn_rescue.clicked.connect(self._run_rescue_now)
        rrow.addWidget(btn_rescue)
        grid.addLayout(rrow, 13, 0, 1, 2)
        self._refresh_rescue_state()

        self.cb_agent_hang = QCheckBox(
            "页面卡死时代人点杀软的全盘扫描（模拟鼠标走界面，不走命令行）")
        self.cb_agent_hang.setChecked(
            getattr(settings, "ENABLE_AGENT_ON_HANG", True))
        grid.addWidget(self.cb_agent_hang, 14, 0, 1, 2)

        grow = QHBoxLayout()
        grow.addWidget(QLabel("卡死判定"))
        self.spin_agent_hang = QSpinBox()
        self.spin_agent_hang.setRange(5, 120)
        self.spin_agent_hang.setSuffix(" 秒")
        self.spin_agent_hang.setValue(
            int(getattr(settings, "AGENT_HANG_SECONDS", 10)))
        grow.addWidget(self.spin_agent_hang)
        grow.addStretch(1)
        grid.addLayout(grow, 15, 0, 1, 2)

        grow2 = QHBoxLayout()
        self.lbl_agent_state = QLabel("检测中…")
        self.lbl_agent_state.setWordWrap(True)
        self.lbl_agent_state.setMinimumWidth(320)
        grow2.addWidget(self.lbl_agent_state, 1)
        btn_agent = QPushButton("立即试一次")
        btn_agent.clicked.connect(self._run_agent_now)
        grow2.addWidget(btn_agent)
        grid.addLayout(grow2, 16, 0, 1, 2)
        self._refresh_agent_state()

        tip = QLabel("阈值与开关保存后立即生效；黑/白名单保存后自动热加载。\n"
                     "提示：危险拦截阈值必须高于可疑提示阈值。\n\n"
                     "熔断后自动查杀：看门狗判定浏览器被强杀或心跳超时后，会调起系统杀软\n"
                     "对整台电脑扫一遍——沙箱被突破时，落地的文件不一定只在隔离区里。\n"
                     "扫描在后台独立进程里跑，看门狗退出也不影响它；启动记录写在 logs\\avscan.log。\n\n"
                     "注意：装了第三方杀软（火绒、360 等）后 Windows Defender 会变成「未运行」，\n"
                     "这时默认扫描调不起来，需要在上面的命令框里填该杀软自己的扫描命令。\n\n"
                     "页面卡死代打：允许命令行的杀软用上面的路径；像火绒这种只认界面的，\n"
                     "超时后会有个短命进程去唤起它、点开下拉箭头、点「全盘查杀」，全程模拟鼠标，\n"
                     "不碰它的自保。同一个浏览器实例 10 分钟内只代打一次，记录在 logs\\agent.log。\n\n"
                     "内置急救箱：给一个杀软都没有的机器兜底。内置扫描器纯 Python 离线运行，\n"
                     "扫临时目录/下载目录/启动项/Run 键，只认确定性证据，可疑的只报不杀；\n"
                     "同时会尝试拉起本机的 360 系统急救箱（没装会提示官网地址）。\n"
                     "报告写在 logs\\rescue\\，记录在 logs\\rescue.log。")
        tip.setWordWrap(True)
        tip.setStyleSheet("color:#667;font-size:12px;")
        grid.addWidget(tip, 17, 0, 1, 2)
        grid.setColumnStretch(1, 1)
        return w

    def _refresh_av_state(self):
        """刷新「检测到哪些杀软」的一行状态"""
        warn = False
        try:
            from shield import avscan
            txt = avscan.status_hint()
            warn = ("接管" in txt) or ("未运行" in txt) or ("未检测到" in txt)
        except Exception as e:  # noqa: BLE001
            txt = f"杀软检测失败：{e}"
            warn = True
        # 火绒这类会从安全中心注销（进程还在），只读 WMI 会漏，这里补一句路径探测结果
        try:
            from shield import agent as agent_mod
            extra = agent_mod.probe_known().get("name") or ""
        except Exception:  # noqa: BLE001
            extra = ""
        if extra and extra not in txt:
            txt += f"；按安装路径另找到 {extra}"
            warn = True
        self.lbl_av_state.setText(txt)
        self.lbl_av_state.setStyleSheet(
            "color:#c2703a;font-size:12px;" if warn
            else "color:#2e9e63;font-size:12px;")

    def _scan_now(self):
        """手动立刻扫一次（用来验证配置是否可用）"""
        try:
            from shield import avscan
        except Exception as e:  # noqa: BLE001
            QMessageBox.warning(self, "不可用", f"查杀模块加载失败：{e}")
            return
        stype = self.combo_av_type.currentData() or "full"
        res = avscan.start(stype, self.edit_av_cmd.text().strip())
        if res.get("ok"):
            QMessageBox.information(
                self, "已启动",
                f"{res['product']} 已在后台开始"
                f"{'全盘' if stype == 'full' else '快速'}扫描。\n\n"
                f"命令：{res['cmd']}\n"
                f"进程 PID：{res['pid']}\n\n"
                "进度请看杀软自己的界面或系统托盘；启动记录在 logs\\avscan.log。")
        else:
            QMessageBox.warning(self, "启动失败",
                                res.get("error") or "未知错误")

    def _refresh_rescue_state(self):
        """显示本机杀软状况 + 360 急救箱是否已安装"""
        try:
            from shield import rescue
            st = rescue.av_status()
            box = rescue.find_sysrescue()
            if st.get("none"):
                txt = "本机没有可用杀软 —— 内置急救箱是第一道，也是唯一一道防线"
                warn = True
            else:
                names = "、".join(st.get("names") or [])
                if not names:
                    names = "Windows Defender" if st.get("defender") else "未知"
                txt = f"本机杀软：{names}；零杀软时内置急救箱自动接手"
                warn = False
            if box:
                txt += f"\n360 系统急救箱：已找到（{box}）"
            else:
                txt += f"\n360 系统急救箱：未安装（官网 {rescue.OFFICIAL_URL}）"
        except Exception as e:  # noqa: BLE001
            txt, warn = f"急救箱检测失败：{e}", True
        self.lbl_rescue_state.setText(txt)
        self.lbl_rescue_state.setStyleSheet(
            "color:#c2703a;font-size:12px;" if warn
            else "color:#2e9e63;font-size:12px;")

    def _run_rescue_now(self):
        """立刻跑一次内置急救扫描，并把 360 急救箱拉起来（如果装了）"""
        import threading

        self.lbl_rescue_state.setText("正在扫描…（临时目录、下载目录、启动项）")

        def _work():
            try:
                from shield import rescue
                res = rescue.emergency(
                    "quick", budget=getattr(settings, "RESCUE_SCAN_BUDGET", 45))
            except Exception as e:  # noqa: BLE001
                res = {"ok": False, "detail": f"执行失败：{e}"}

            def _done():
                self._refresh_rescue_state()
                scan = res.get("scan") or {}
                if not res.get("ok"):
                    QMessageBox.warning(self, "急救失败", res.get("detail", ""))
                    return
                n = len(scan.get("hits") or [])
                msg = (f"扫了 {scan.get('scanned', 0)} 个文件，用时 "
                       f"{scan.get('duration', 0)} 秒，发现 {n} 条。\n\n"
                       f"报告：{scan.get('report') or '（未生成）'}")
                box = res.get("sysrescue") or {}
                if box.get("ok"):
                    msg += "\n\n已打开 360 系统急救箱，点「开始急救」。"
                else:
                    msg += (f"\n\n本机没有 360 系统急救箱，需要更强查杀时去官网下载：\n"
                            f"{(box.get('url') or '')}")
                QMessageBox.information(self, "急救扫描完成", msg)

            # 回到 UI 线程再弹窗
            from PySide6.QtCore import QTimer
            QTimer.singleShot(0, _done)

        threading.Thread(target=_work, daemon=True).start()

    def _refresh_agent_state(self):
        """显示 Agent 上次代打的结果（读 logs\\agent.log 末尾）"""
        import os
        p = os.path.join(settings.LOG_DIR, "agent.log")
        txt, warn = "还没有代打记录（页面没卡过，或从没触发）", False
        try:
            if os.path.isfile(p) and os.path.getsize(p) > 0:
                with open(p, "r", encoding="utf-8", errors="replace") as f:
                    lines = [ln.strip() for ln in f if ln.strip()]
                last = ""
                for ln in reversed(lines):
                    if "结果：" in ln:
                        last = ln
                        break
                last = last or (lines[-1] if lines else "")
                if last:
                    txt = last.split("] ", 1)[-1].replace("结果：", "", 1)
                    warn = "'ok': False" in last or "失败" in last
        except OSError as e:
            txt, warn = f"读取记录失败：{e}", True
        self.lbl_agent_state.setText(f"上次代打：{txt}")
        self.lbl_agent_state.setStyleSheet(
            "color:#c2703a;font-size:12px;" if warn
            else "color:#2e9e63;font-size:12px;")

    def _run_agent_now(self):
        """不卡也手动跑一次代打，用来验证界面路线通不通"""
        import os
        import subprocess
        import sys
        try:
            if getattr(sys, "frozen", False):
                cmd = [sys.executable, "--agent-scan"]
            else:
                cmd = [sys.executable,
                       os.path.join(os.path.dirname(os.path.dirname(
                           os.path.abspath(__file__))), "main.py"),
                       "--agent-scan"]
            subprocess.Popen(cmd, creationflags=0x00000008,
                             close_fds=True)
        except Exception as e:  # noqa: BLE001
            QMessageBox.warning(self, "启动失败", f"代打进程起不来：{e}")
            return
        QMessageBox.information(
            self, "已开始",
            "代打进程已经跑了，会在十几秒内唤起杀软并点开全盘查杀。\n\n"
            "印证方式：看杀软自己的窗口；记录写在 logs\\agent.log。\n"
            "注意这是真扫描，验证完记得在杀软界面点停止。")

    # ---- 通用页：启动页 / 搜索引擎 / 下载目录 ----
    def _build_general_tab(self):
        w = QWidget()
        grid = QGridLayout(w)

        grid.addWidget(QLabel("启动时打开"), 0, 0)
        self.combo_start = QComboBox()
        self.combo_start.addItem("内置起始页", "start")
        self.combo_start.addItem("自定义网址", "url")
        if settings.START_PAGE_MODE == "url" and settings.START_PAGE_URL:
            self.combo_start.setCurrentIndex(1)
        grid.addWidget(self.combo_start, 0, 1)

        self.edit_start_url = QLineEdit(settings.START_PAGE_URL)
        self.edit_start_url.setPlaceholderText("自定义启动网址，如 https://www.baidu.com")
        grid.addWidget(self.edit_start_url, 1, 0, 1, 2)

        grid.addWidget(QLabel("搜索引擎（起始页搜索框）"), 2, 0)
        self.combo_engine = QComboBox()
        for name, tpl in _SEARCH_ENGINES:
            self.combo_engine.addItem(name, tpl)
        self.combo_engine.addItem("自定义", "__custom__")
        idx = 0
        for i, (_n, tpl) in enumerate(_SEARCH_ENGINES):
            if settings.SEARCH_URL == tpl:
                idx = i
                break
        else:
            idx = self.combo_engine.count() - 1     # 自定义
        self.combo_engine.setCurrentIndex(idx)
        grid.addWidget(self.combo_engine, 2, 1)

        self.edit_engine_custom = QLineEdit(
            "" if settings.SEARCH_URL in [t for _n, t in _SEARCH_ENGINES]
            else settings.SEARCH_URL)
        self.edit_engine_custom.setPlaceholderText(
            "自定义模板，必须包含 {q}，如 https://example.com/search?q={q}")
        grid.addWidget(self.edit_engine_custom, 3, 0, 1, 2)

        grid.addWidget(QLabel("下载保存目录（检疫放行后的文件）"), 4, 0)
        dir_row = QHBoxLayout()
        self.edit_download_dir = QLineEdit(settings.DOWNLOADS_DIR)
        dir_row.addWidget(self.edit_download_dir, 1)
        btn_browse = QPushButton("浏览…")
        btn_browse.clicked.connect(self._pick_download_dir)
        dir_row.addWidget(btn_browse)
        grid.addLayout(dir_row, 4, 1)

        tip = QLabel("自定义启动网址留空时仍使用内置起始页；搜索模板必须包含 {q}；"
                     "下载目录不存在会自动创建。")
        tip.setWordWrap(True)
        tip.setStyleSheet("color:#667;font-size:12px;")
        grid.addWidget(tip, 5, 0, 1, 2)
        grid.setColumnStretch(1, 1)

        self.combo_start.currentIndexChanged.connect(self._sync_general_state)
        self.combo_engine.currentIndexChanged.connect(self._sync_general_state)
        self._sync_general_state()
        return w

    def _sync_general_state(self):
        self.edit_start_url.setEnabled(self.combo_start.currentData() == "url")
        self.edit_engine_custom.setEnabled(
            self.combo_engine.currentData() == "__custom__")

    def _pick_download_dir(self):
        d = QFileDialog.getExistingDirectory(
            self, "选择下载保存目录", self.edit_download_dir.text().strip() or "")
        if d:
            self.edit_download_dir.setText(d)

    # ---- 浏览控制页：脚本 / 图片 / 缩放 / 清除数据 ----
    def _build_browse_tab(self):
        w = QWidget()
        lay = QVBoxLayout(w)

        self.cb_js = QCheckBox("启用 JavaScript（关闭后网页脚本无法运行，更安全，"
                               "但部分网站会显示异常）")
        self.cb_js.setChecked(settings.ENABLE_JS)
        lay.addWidget(self.cb_js)

        self.cb_images = QCheckBox("加载网页图片（关闭可省流量并阻止追踪像素，"
                                   "图片会显示为占位）")
        self.cb_images.setChecked(settings.ENABLE_IMAGES)
        lay.addWidget(self.cb_images)

        zoom_row = QHBoxLayout()
        zoom_row.addWidget(QLabel("页面缩放比例"))
        self.combo_zoom = QComboBox()
        for label, factor in _ZOOM_OPTIONS:
            self.combo_zoom.addItem(label, factor)
        for i, (_l, f) in enumerate(_ZOOM_OPTIONS):
            if abs(f - settings.PAGE_ZOOM) < 0.001:
                self.combo_zoom.setCurrentIndex(i)
                break
        zoom_row.addWidget(self.combo_zoom)
        zoom_row.addStretch(1)
        lay.addLayout(zoom_row)

        lay.addSpacing(10)
        perf_row = QHBoxLayout()
        perf_row.addWidget(QLabel("页面性能档位"))
        self.combo_perf = QComboBox()
        for label, key in _PERF_OPTIONS:
            self.combo_perf.addItem(label, key)
        for i, (_l, key) in enumerate(_PERF_OPTIONS):
            if key == settings.PERF_MODE:
                self.combo_perf.setCurrentIndex(i)
                break
        perf_row.addWidget(self.combo_perf)
        perf_row.addStretch(1)
        lay.addLayout(perf_row)

        perf_tip = QLabel("流畅优先会关闭动画、过渡、背景模糊与 WebGL/2D 加速，"
                          "适合 B 站、抖音这类重动效页面在弱机或弱网下滚动卡顿时使用；"
                          "视频本身仍可正常播放。")
        perf_tip.setWordWrap(True)
        perf_tip.setStyleSheet("color:#667;font-size:12px;")
        lay.addWidget(perf_tip)

        lay.addSpacing(10)
        self.cb_net_hint = QCheckBox("加载偏慢时在状态栏提示，并给出网络建议"
                                     "（切流量 / 测网速 / 重试）")
        self.cb_net_hint.setChecked(settings.ENABLE_NET_HINT)
        lay.addWidget(self.cb_net_hint)

        lay.addSpacing(8)
        btn_clear = QPushButton("清除浏览数据")
        btn_clear.clicked.connect(self._clear_browsing_data)
        lay.addWidget(btn_clear, 0, Qt.AlignLeft)

        tip = QLabel("清除浏览数据会清空 HTTP 缓存与下载隔离区（含已封锁文件），"
                     "不影响黑/白名单与设置。脚本/图片/缩放设置保存后对所有标签页立即生效。")
        tip.setWordWrap(True)
        tip.setStyleSheet("color:#667;font-size:12px;")
        lay.addWidget(tip)
        lay.addStretch(1)
        return w

    def _clear_browsing_data(self):
        ret = QMessageBox.question(
            self, "清除浏览数据",
            "将清除：\n"
            "· HTTP 缓存（浏览器缓存目录）\n"
            "· 下载隔离区内的全部文件（包括已封锁文件）\n\n"
            "此操作不可恢复，是否继续？",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
        if ret != QMessageBox.Yes:
            return

        notes = []
        # 1) HTTP 缓存：优先用 Qt 接口（运行中删目录会被占用）
        prof = getattr(self.parent(), "profile", None)
        if prof is not None:
            try:
                prof.clearHttpCache()
                notes.append("HTTP 缓存已清除")
            except Exception:  # noqa: BLE001
                notes.append("HTTP 缓存清除失败（可能被占用）")
        else:
            notes.append("HTTP 缓存未清除（未找到浏览器配置）")

        # 2) 隔离区文件
        import os
        import shutil
        import stat
        n = 0
        failed = 0
        qdir = settings.QUARANTINE_DIR
        if os.path.isdir(qdir):
            for name in os.listdir(qdir):
                p = os.path.join(qdir, name)
                try:
                    if os.path.isdir(p):
                        shutil.rmtree(p, ignore_errors=True)
                    else:
                        try:
                            os.chmod(p, stat.S_IWRITE)
                        except OSError:
                            pass
                        os.remove(p)
                    n += 1
                except OSError:
                    failed += 1
        notes.append(f"隔离区已清理 {n} 个文件" + (f"，{failed} 个占用未删除" if failed else ""))

        QMessageBox.information(self, "清除完成", "\n".join(notes))

    # ---- 威胁情报页（免费情报源 + Google Safe Browsing） ----
    def _build_intel_tab(self):
        w = QWidget()
        lay = QVBoxLayout(w)

        # —— 免费情报源（不需要账号）——
        self.cb_feed = QCheckBox("启用免费威胁情报源（钓鱼 / 恶意域名台账，无需账号）")
        self.cb_feed.setChecked(settings.ENABLE_FEED)
        lay.addWidget(self.cb_feed)

        row_feed = QHBoxLayout()
        row_feed.addWidget(QLabel("更新间隔（小时）"))
        self.spin_feed_interval = QSpinBox()
        self.spin_feed_interval.setRange(1, 72)
        self.spin_feed_interval.setValue(int(settings.FEED_INTERVAL_HOURS))
        row_feed.addWidget(self.spin_feed_interval)
        self.lbl_feed_hits = QLabel()
        self.lbl_feed_hits.setStyleSheet("color:#2e9e63;font-weight:600;")
        row_feed.addWidget(self.lbl_feed_hits, 1)
        lay.addLayout(row_feed)

        tip_feed = QLabel(
            "内置源：Phishing Army（社区钓鱼域名台账）、URLhaus 镜像（恶意 URL 衍生域名）。\n"
            "均为公开纯文本列表，直接 GET 下载，不需要注册、不需要 API Key、不占配额。\n"
            "下载后合并写成 data\\feed_hits.txt，浏览器立即按新名单拦截；断网也照旧生效。")
        tip_feed.setWordWrap(True)
        tip_feed.setStyleSheet("color:#666;background:#f2f8f4;padding:10px;border-radius:6px;")
        lay.addWidget(tip_feed)

        line = QLabel("———— 以下为 Google Safe Browsing（可选，需要 API Key）————")
        line.setStyleSheet("color:#999;padding:6px 0;")
        lay.addWidget(line)

        self.cb_gsb = QCheckBox("启用 Google Safe Browsing 定时情报同步")
        self.cb_gsb.setChecked(settings.ENABLE_GSB)
        lay.addWidget(self.cb_gsb)

        grid = QGridLayout()
        grid.addWidget(QLabel("API Key"), 0, 0)
        self.edit_key = QLineEdit(settings.GSB_API_KEY)
        self.edit_key.setEchoMode(QLineEdit.Password)
        self.edit_key.setPlaceholderText("在 Google Cloud Console 启用 Safe Browsing API 后创建")
        grid.addWidget(self.edit_key, 0, 1)

        grid.addWidget(QLabel("代理"), 1, 0)
        self.edit_gsb_proxy = QLineEdit(settings.GSB_PROXY)
        self.edit_gsb_proxy.setPlaceholderText("留空=跟随系统代理；例 http://127.0.0.1:7897")
        grid.addWidget(self.edit_gsb_proxy, 1, 1)

        grid.addWidget(QLabel("同步间隔（分钟）"), 2, 0)
        self.spin_gsb_interval = QSpinBox()
        self.spin_gsb_interval.setRange(5, 1440)
        self.spin_gsb_interval.setValue(int(settings.GSB_INTERVAL_MINUTES))
        grid.addWidget(self.spin_gsb_interval, 2, 1)
        lay.addLayout(grid)

        row = QHBoxLayout()
        self.btn_gsb_test = QPushButton("测试连接")
        self.btn_gsb_test.clicked.connect(self._test_gsb)
        row.addWidget(self.btn_gsb_test)
        self.lbl_gsb_state = QLabel("")
        self.lbl_gsb_state.setStyleSheet("color:#555;")
        row.addWidget(self.lbl_gsb_state, 1)
        lay.addLayout(row)

        tip = QLabel(
            "工作原理：Google Safe Browsing v4 已弃用，现用 v5 的 urls:search 接口\n"
            "（GET https://safebrowsing.googleapis.com/v5/urls:search，单次最多 50 个网址）。\n"
            "开启后按间隔把访问过的网址批量送检；命中项写入 data\\gsb_hits.txt 并立即生效，\n"
            "之后离线也照本地名单拦截。Google 不提供明文本地黑名单下载，\n"
            "因此这里是“定时同步 + 本地固化”，与手工黑名单共同组成拦截依据。\n"
            "国内直连不通，请在代理里填本机代理端口。")
        tip.setWordWrap(True)
        tip.setStyleSheet("color:#666;background:#f6f7f9;padding:10px;border-radius:6px;")
        lay.addWidget(tip)

        self.lbl_gsb_hits = QLabel()
        self.lbl_gsb_hits.setStyleSheet("color:#2e9e63;font-weight:600;")
        lay.addWidget(self.lbl_gsb_hits)
        lay.addStretch(1)
        self._refresh_gsb_hits()
        self._refresh_feed_hits()
        return w

    # ---- 内容管控页 ----
    def _build_control_tab(self):
        w = QWidget()
        lay = QVBoxLayout(w)

        # —— 第一道防线：内容域名库（开门就拦，不等画面） ——
        self.cb_content_db = QCheckBox(
            "启用内容域名库（色情 / 赌博站点整表，域名命中即封杀）")
        self.cb_content_db.setChecked(settings.ENABLE_CONTENT_DB)
        lay.addWidget(self.cb_content_db)

        cgrid = QGridLayout()
        cgrid.addWidget(QLabel("色情库更新间隔（小时）"), 0, 0)
        self.spin_content_interval = QSpinBox()
        self.spin_content_interval.setRange(6, 168)
        self.spin_content_interval.setValue(
            max(6, min(168, int(settings.CONTENT_DB_INTERVAL_HOURS))))
        cgrid.addWidget(self.spin_content_interval, 0, 1)
        lay.addLayout(cgrid)

        self.lbl_content_hits = QLabel("本地内容域名库：统计中…")
        self.lbl_content_hits.setStyleSheet("color:#2e9e63;padding:2px 0;")
        lay.addWidget(self.lbl_content_hits)
        self._refresh_content_hits()

        line = QLabel("")
        line.setFixedHeight(1)
        line.setStyleSheet("background:#e3e7eb;margin:8px 0;")
        lay.addWidget(line)

        self.cb_live = QCheckBox("启用直播内容管控（独立进程实时抽查画面）")
        self.cb_live.setChecked(settings.ENABLE_LIVE_GUARD)
        lay.addWidget(self.cb_live)

        self.cb_zero_trust = QCheckBox(
            "零信任：白名单压不住内容证据（已判定违规的站点加白也照样封）")
        self.cb_zero_trust.setChecked(getattr(settings, "ENABLE_ZERO_TRUST", True))
        lay.addWidget(self.cb_zero_trust)

        self.cb_dns_guard = QCheckBox(
            "DNS 核验：解析到已封杀站点的 IP 即按换皮域名封杀")
        self.cb_dns_guard.setChecked(getattr(settings, "ENABLE_DNS_GUARD", True))
        lay.addWidget(self.cb_dns_guard)

        grid = QGridLayout()
        grid.addWidget(QLabel("抽查间隔（秒）"), 0, 0)
        self.spin_live_interval = QSpinBox()
        self.spin_live_interval.setRange(1, 30)
        self.spin_live_interval.setValue(
            max(1, min(30, int(round(settings.LIVE_GUARD_INTERVAL)))))
        grid.addWidget(self.spin_live_interval, 0, 1)

        grid.addWidget(QLabel("画面裸露占比阈值（%）"), 1, 0)
        self.spin_live_skin = QSpinBox()
        self.spin_live_skin.setRange(10, 90)
        self.spin_live_skin.setSingleStep(5)
        self.spin_live_skin.setValue(
            int(round(settings.LIVE_SKIN_THRESHOLD * 100)))
        grid.addWidget(self.spin_live_skin, 1, 1)

        grid.addWidget(QLabel("豁免关键词（逗号分隔）"), 2, 0)
        self.edit_exempt = QLineEdit("，".join(settings.LIVE_EXEMPT_WORDS))
        self.edit_exempt.setPlaceholderText("抖音，douyin")
        grid.addWidget(self.edit_exempt, 2, 1)
        lay.addLayout(grid)

        tip = QLabel(
            "两层防线，先域名后画面：\n\n"
            "① 内容域名库（本页上半部分，先拦下来再说）\n"
            "  · 色情库约 49 万条，来自公开的 oisd nsfw 整表，定时自动更新；\n"
            "  · 赌博库约 4.5 千条，随安装包内置；\n"
            "  · 域名（含子域）命中即拦截，不给「仍然访问」，加白名单可豁免；\n"
            "  · 状态栏「内容库 xx 万」点一下可立即更新。\n\n"
            "② 直播画面管控（下半部分，管漏网的直播站）\n"
            "判定方式：浏览器另起一个守卫进程，每隔几秒拿走当前页的缩略画面（96×54）\n"
            "与可见文字，做两件事——统计肤色像素占比、扫描色情/赌博/直播特征词。\n\n"
            "封杀条件（任一命中即封，不给「仍然访问」）：\n"
            "  · 命中明牌站点特征（香蕉直播、蜜桃直播、新葡京等）\n"
            "  · 色情词 + 直播特征，或色情词 ≥ 2 条\n"
            "  · 赌博词 + （直播特征 或 赌博词 ≥ 2 条）\n"
            "  · 画面肤色占比超阈值 + 页面有直播/色情迹象\n\n"
            "封杀动作：域名永久写入黑名单、同域标签页一并关闭、事件记入\n"
            "logs\\incidents\\live_guard.log.jsonl，换标签也进不去。\n\n"
            "豁免：页面属于豁免关键词（默认抖音/douyin，域名、标题或正文命中）时整体放行，\n"
            "在抖音里刷到擦边内容不处理。")
        tip.setWordWrap(True)
        tip.setStyleSheet("color:#666;background:#fdf3f4;padding:10px;border-radius:6px;")
        lay.addWidget(tip)
        lay.addStretch(1)
        return w

    def _refresh_content_hits(self):
        def count(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    return len([x for x in f if x.strip() and not x.strip().startswith("#")])
            except OSError:
                return 0
        a = count(settings.ADULT_HITS_FILE)
        g = count(settings.GAMBLE_HITS_FILE)
        self.lbl_content_hits.setText(
            f"本地内容域名库：色情 {a:,} 条 · 赌博 {g:,} 条")

    def _refresh_feed_hits(self):
        try:
            with open(settings.FEED_HITS_FILE, "r", encoding="utf-8") as f:
                n = len([x for x in f if x.strip() and not x.strip().startswith("#")])
        except OSError:
            n = 0
        self.lbl_feed_hits.setText(f"本地情报名单：{n:,} 条")

    def _refresh_gsb_hits(self):
        try:
            with open(settings.GSB_HITS_FILE, "r", encoding="utf-8") as f:
                n = len([x for x in f if x.strip() and not x.strip().startswith("#")])
        except OSError:
            n = 0
        self.lbl_gsb_hits.setText(f"已固化到本地的 Google 命中域名：{n} 条")

    def _test_gsb(self):
        """用当前输入的 key/代理做一次真实查询（后台线程，避免卡界面）"""
        import threading

        from PySide6.QtCore import QTimer

        from shield import safebrowsing

        key = self.edit_key.text().strip()
        if not key:
            QMessageBox.warning(self, "缺少 API Key",
                                "请先填写 Google Safe Browsing 的 API Key。")
            return
        client = safebrowsing.SafeBrowsingClient(
            key, self.edit_gsb_proxy.text().strip(), settings.GSB_TIMEOUT)
        self.btn_gsb_test.setEnabled(False)
        self.lbl_gsb_state.setText("正在连接 Google…")
        self.lbl_gsb_state.setStyleSheet("color:#555;")
        box = {"done": False, "result": None}

        def work():
            box["result"] = client.search(["http://malware.testing.google.test/"])
            box["done"] = True

        threading.Thread(target=work, daemon=True).start()

        timer = QTimer(self)
        timer.setInterval(200)

        def poll():
            if not box["done"]:
                return
            timer.stop()
            self.btn_gsb_test.setEnabled(True)
            r = box["result"]
            if r and r.ok:
                self.lbl_gsb_state.setText(
                    f"连接正常，返回 {len(r.threats)} 条匹配，缓存 {r.ttl}s")
                self.lbl_gsb_state.setStyleSheet("color:#2e9e63;")
            else:
                self.lbl_gsb_state.setText(f"连接失败：{r.error if r else '未知错误'}")
                self.lbl_gsb_state.setStyleSheet("color:#c0392b;")

        timer.timeout.connect(poll)
        timer.start()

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
        settings.ENABLE_ADBLOCK_NET = self.cb_adblock.isChecked()
        settings.ENABLE_DOWNLOAD_SHIELD = self.cb_dlshield.isChecked()
        settings.BLOCK_EXECUTABLE_DOWNLOAD = self.cb_blkexe.isChecked()
        settings.EXE_QUARANTINE_ONLY = self.cb_exe_qonly.isChecked()
        settings.ENABLE_DOWNLOAD_SOURCE_GATE = self.cb_dlsrc.isChecked()

        # ---- 通用设置：启动页 / 搜索引擎 / 下载目录 ----
        import os
        mode = self.combo_start.currentData()
        start_url = self.edit_start_url.text().strip()
        if mode == "url":
            if not start_url:
                QMessageBox.warning(self, "参数错误",
                                    "选择了自定义启动网址，但网址为空。")
                return
            if "://" not in start_url:
                start_url = "https://" + start_url

        engine_tpl = self.combo_engine.currentData()
        if engine_tpl == "__custom__":
            engine_tpl = self.edit_engine_custom.text().strip()
            if "{q}" not in engine_tpl:
                QMessageBox.warning(self, "参数错误",
                                    "自定义搜索模板必须包含 {q} 占位符，"
                                    "例如 https://example.com/search?q={q}")
                return
        elif not engine_tpl:
            QMessageBox.warning(self, "参数错误", "请选择搜索引擎。")
            return

        download_dir = self.edit_download_dir.text().strip()
        if not download_dir:
            QMessageBox.warning(self, "参数错误", "下载保存目录不能为空。")
            return
        try:
            os.makedirs(download_dir, exist_ok=True)
        except OSError as e:
            QMessageBox.critical(self, "目录无效", f"无法创建下载目录：\n{e}")
            return

        settings.START_PAGE_MODE = mode
        settings.START_PAGE_URL = start_url
        settings.SEARCH_URL = engine_tpl
        settings.DOWNLOADS_DIR = download_dir
        settings.ENABLE_JS = self.cb_js.isChecked()
        settings.ENABLE_IMAGES = self.cb_images.isChecked()
        settings.PAGE_ZOOM = float(self.combo_zoom.currentData())
        settings.PERF_MODE = self.combo_perf.currentData()
        settings.ENABLE_NET_HINT = self.cb_net_hint.isChecked()
        settings.ENABLE_GSB = self.cb_gsb.isChecked()
        settings.GSB_API_KEY = self.edit_key.text().strip()
        settings.GSB_PROXY = self.edit_gsb_proxy.text().strip()
        settings.GSB_INTERVAL_MINUTES = int(self.spin_gsb_interval.value())
        settings.ENABLE_FEED = self.cb_feed.isChecked()
        settings.FEED_INTERVAL_HOURS = int(self.spin_feed_interval.value())

        # ---- 内容管控：域名库 + 直播画面监控 ----
        settings.ENABLE_CONTENT_DB = self.cb_content_db.isChecked()
        settings.CONTENT_DB_INTERVAL_HOURS = int(self.spin_content_interval.value())
        exempt_raw = self.edit_exempt.text().replace("，", ",")
        exempt_words = [x.strip() for x in exempt_raw.split(",") if x.strip()]
        settings.ENABLE_LIVE_GUARD = self.cb_live.isChecked()
        settings.ENABLE_ZERO_TRUST = self.cb_zero_trust.isChecked()
        settings.ENABLE_DNS_GUARD = self.cb_dns_guard.isChecked()
        settings.LIVE_GUARD_INTERVAL = float(self.spin_live_interval.value())
        settings.LIVE_SKIN_THRESHOLD = self.spin_live_skin.value() / 100.0
        settings.LIVE_EXEMPT_WORDS = exempt_words

        # ---- 熔断后自动查杀 ----
        settings.ENABLE_AV_SCAN_ON_EMERGENCY = self.cb_av_scan.isChecked()
        settings.AV_SCAN_TYPE = self.combo_av_type.currentData() or "full"
        settings.AV_SCAN_CMD = self.edit_av_cmd.text().strip()

        # ---- 页面卡死代打 ----
        settings.ENABLE_AGENT_ON_HANG = self.cb_agent_hang.isChecked()
        settings.AGENT_HANG_SECONDS = int(self.spin_agent_hang.value())
        settings.ENABLE_RESCUE_BOX = self.cb_rescue.isChecked()

        # 持久化
        try:
            os.makedirs(settings.DATA_DIR, exist_ok=True)
            with open(settings.USER_CONFIG_FILE, "w", encoding="utf-8") as f:
                json.dump({
                    "block_threshold": block,
                    "warn_threshold": warn,
                    "enable_blocklist": settings.ENABLE_BLOCKLIST,
                    "enable_heuristic": settings.ENABLE_HEURISTIC,
                    "enable_adblock_net": settings.ENABLE_ADBLOCK_NET,
                    "enable_download_shield": settings.ENABLE_DOWNLOAD_SHIELD,
                    "block_executable_download": settings.BLOCK_EXECUTABLE_DOWNLOAD,
                    "exe_quarantine_only": settings.EXE_QUARANTINE_ONLY,
                    "enable_download_source_gate":
                        settings.ENABLE_DOWNLOAD_SOURCE_GATE,
                    "start_page_mode": settings.START_PAGE_MODE,
                    "start_page_url": settings.START_PAGE_URL,
                    "search_url": settings.SEARCH_URL,
                    "downloads_dir": settings.DOWNLOADS_DIR,
                    "page_zoom": settings.PAGE_ZOOM,
                    "enable_js": settings.ENABLE_JS,
                    "enable_images": settings.ENABLE_IMAGES,
                    "enabled_extensions": settings.ENABLED_EXTENSIONS,
                    "perf_mode": settings.PERF_MODE,
                    "enable_net_hint": settings.ENABLE_NET_HINT,
                    "enable_gsb": settings.ENABLE_GSB,
                    "gsb_api_key": settings.GSB_API_KEY,
                    "gsb_proxy": settings.GSB_PROXY,
                    "gsb_interval_minutes": settings.GSB_INTERVAL_MINUTES,
                    "enable_feed": settings.ENABLE_FEED,
                    "feed_interval_hours": settings.FEED_INTERVAL_HOURS,
                    "enable_live_guard": settings.ENABLE_LIVE_GUARD,
                    "live_guard_interval": settings.LIVE_GUARD_INTERVAL,
                    "live_skin_threshold": settings.LIVE_SKIN_THRESHOLD,
                    "live_exempt_words": settings.LIVE_EXEMPT_WORDS,
                    "enable_content_db": settings.ENABLE_CONTENT_DB,
                    "content_db_interval_hours": settings.CONTENT_DB_INTERVAL_HOURS,
                    "enable_zero_trust": settings.ENABLE_ZERO_TRUST,
                    "enable_dns_guard": settings.ENABLE_DNS_GUARD,
                    "enable_av_scan": settings.ENABLE_AV_SCAN_ON_EMERGENCY,
                    "av_scan_type": settings.AV_SCAN_TYPE,
                    "av_scan_cmd": settings.AV_SCAN_CMD,
                    "enable_agent_on_hang": settings.ENABLE_AGENT_ON_HANG,
                    "agent_hang_seconds": settings.AGENT_HANG_SECONDS,
                    "enable_rescue_box": settings.ENABLE_RESCUE_BOX,
                    "rescue_scan_budget": settings.RESCUE_SCAN_BUDGET,
                }, f, ensure_ascii=False, indent=2)
        except OSError as e:
            QMessageBox.critical(self, "保存失败",
                                 f"写入 {settings.USER_CONFIG_FILE} 失败：{e}")
            return

        # 规则热加载
        self.detector.reload()
        self.accept()
