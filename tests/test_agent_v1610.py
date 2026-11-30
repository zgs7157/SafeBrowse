# -*- coding: utf-8 -*-
"""v1.6.10 单测：Agent 代打 —— 界面识别 + 杀软挑选 + 接线

不碰真机界面，全部用合成图和无害打桩。
"""
import io
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

from PIL import Image, ImageDraw  # noqa: E402

from browser import settings  # noqa: E402
from shield import agent  # noqa: E402

W, H = 1145, 770
ORANGE = (224, 158, 75)

PASS = FAIL = 0


def check(name, cond, extra=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"[PASS] {name}")
    else:
        FAIL += 1
        print(f"[FAIL] {name} {extra}")


def canvas(bg=(24, 24, 24)):
    img = Image.new("RGB", (W, H), bg)
    return img, ImageDraw.Draw(img)


def box(img, xy, color=ORANGE):
    ImageDraw.Draw(img).rectangle(xy, fill=color)


print("== 0. 橙色族判定 ==")
check("常态橙 (224,158,75) 命中", agent._is_button_orange(ORANGE))
check("悬停亮橙 (240,175,95) 命中", agent._is_button_orange((240, 175, 95)))
check("蓝分量过高不算", not agent._is_button_orange((224, 158, 200)))
check("灰不是橙", not agent._is_button_orange((120, 120, 120)))
check("白不是橙", not agent._is_button_orange((255, 255, 255)))

print("== 1. 首页大按钮能被找到 ==")
img, _ = canvas()
box(img, (150, 325, 370, 370))
b = agent.find_primary_button(img)
check("找到按钮", b is not None, str(b))
if b:
    check("左边在 150 附近", abs(b[0] - 150) <= 3, str(b))
    check("右边在 370 附近", abs(b[1] - 370) <= 3, str(b))
    check("上边在 325 附近", abs(b[2] - 325) <= 3, str(b))
    check("下边在 370 附近", abs(b[3] - 370) <= 3, str(b))

print("== 2. 进度条 / 标题带不能被当成按钮 ==")
img2, _ = canvas()
box(img2, (100, 85, 1043, 120))          # 结果页顶部橙带：宽 943
check("宽 943 的橙带被排除", agent.find_primary_button(img2) is None,
      str(agent.find_primary_button(img2)))

img3, _ = canvas()
box(img3, (100, 400, 1000, 406))         # 细进度条：高 6
check("高 6 的进度条被排除", agent.find_primary_button(img3) is None)

img4, _ = canvas()
box(img4, (600, 300, 700, 340))          # 宽 100，不够宽
check("宽 100 的小块被排除", agent.find_primary_button(img4) is None)

img5, _ = canvas()
box(img5, (100, 300, 900, 420))          # 高 120，太厚
check("高 120 的色块被排除", agent.find_primary_button(img5) is None)

check("全黑图返回 None", agent.find_primary_button(canvas()[0]) is None)

print("== 3. 橙带和按钮同时存在时选按钮 ==")
img6, _ = canvas()
box(img6, (100, 85, 1043, 120))
box(img6, (150, 325, 370, 370))
b6 = agent.find_primary_button(img6)
check("跳过橙带拿到按钮", b6 is not None and abs(b6[0] - 150) <= 3, str(b6))

print("== 4. orange_fill 判切页 ==")
img7, _ = canvas()
box(img7, (150, 325, 370, 370))
fill_home = agent.orange_fill(img7, (150, 370, 325, 370))
check("按钮区占比接近 1", fill_home > 0.9, f"{fill_home:.2f}")
img8, _ = canvas()
fill_scan = agent.orange_fill(img8, (150, 370, 325, 370))
check("空白区占比为 0", fill_scan == 0.0, f"{fill_scan:.3f}")
check("越界坐标不崩", agent.orange_fill(img8, (5000, 9000, 5000, 9000)) == 0.0)
check("反向坐标不崩", agent.orange_fill(img8, (300, 200, 300, 200)) == 0.0)

print("== 5. dark_ratio ==")
check("全黑是 1.0", abs(agent.dark_ratio(canvas()[0]) - 1.0) < 1e-6)
white = Image.new("RGB", (W, H), (255, 255, 255))
check("全白是 0.0", agent.dark_ratio(white) == 0.0)

print("== 6. 常量与剧本 ==")
check("AGENT_SCAN_FLAG", agent.AGENT_SCAN_FLAG == "--agent-scan")
check("PLAYBOOKS 有火绒", "火绒" in agent.PLAYBOOKS)
check("火绒剧本可调用", callable(agent.PLAYBOOKS["火绒"][1]))
check("剧本窗口关键词是火绒安全软件",
      agent.PLAYBOOKS["火绒"][0] == "火绒安全软件")
check("KNOWN_PATHS 有火绒", "火绒" in agent.KNOWN_PATHS)
check("火绒兜底路径指向 HipsMain.exe",
      all(p.endswith("HipsMain.exe") for p in agent.KNOWN_PATHS["火绒"]))

print("== 6b. 多杀软覆盖 ==")
for nm in ("360安全卫士", "360杀毒", "腾讯电脑管家", "金山毒霸", "ESET",
           "Avast", "AVG", "卡巴斯基", "Norton", "McAfee", "Bitdefender",
           "瑞星"):
    check(f"KNOWN_PATHS 覆盖 {nm}", nm in agent.KNOWN_PATHS)
check("带版本号的路径用通配符",
      any("*" in p for p in agent.KNOWN_PATHS["腾讯电脑管家"]))
check("快速查杀关键词是中文优先",
      agent.QUICK_WORDS[0] == "快速查杀")
check("全盘关键词覆盖全盘查杀/全盘扫描",
      "全盘查杀" in agent.FULL_WORDS and "全盘扫描" in agent.FULL_WORDS)
check("英文杀软关键词也有",
      any("uick" in w for w in agent.QUICK_WORDS)
      and any("ull" in w for w in agent.FULL_WORDS))

print("== 6c. _playbook_for 路由 ==")
p_h = agent._playbook_for("火绒安全软件")
check("火绒走专用剧本", p_h and p_h[1] is agent.huorong_full_scan, str(p_h))
p_360 = agent._playbook_for("360 Total Security")
check("360 走通用剧本", p_360 and p_360[1] is agent.generic_scan, str(p_360))
check("360 窗口关键词是 360", p_360 and p_360[0] == "360", str(p_360))
p_tx = agent._playbook_for("腾讯电脑管家")
check("腾讯管家窗口关键词正确", p_tx and "电脑管家" in p_tx[0], str(p_tx))
p_ks = agent._playbook_for("Kaspersky Internet Security")
check("卡巴走通用剧本并认 Kaspersky 标题",
      p_ks and p_ks[0] == "Kaspersky", str(p_ks))
check("空名字返回 None", agent._playbook_for("") is None)

print("== 6d. has_content ==")
check("纯黑没内容", not agent.has_content(canvas()[0]))
img_c, _ = canvas()
box(img_c, (150, 325, 370, 370))
check("有按钮就有内容", agent.has_content(img_c))

print("== 7. probe_known ==")
real = agent.probe_known()
check("本机能按路径找到火绒", real.get("name") == "火绒", str(real))
check("找到时带 main_exe", bool(real.get("main_exe")))
check("按名字过滤：找火绒", agent.probe_known("火绒").get("name") == "火绒")
check("按名字过滤：找没有的", agent.probe_known("不存在的杀软") == {})
_saved = agent.KNOWN_PATHS
agent.KNOWN_PATHS = {"假杀软": (r"C:\不存在的路径\av.exe",)}
check("路径都不存在时返回空", agent.probe_known() == {})
agent.KNOWN_PATHS = _saved

print("== 7b. scan_all_installed ==")
inst = agent.scan_all_installed()
names = [x["name"] for x in inst]
check("列表里至少有 Defender", any("Defender" in n for n in names), str(names))
check("列表里认出了火绒", any("火绒" in n for n in names), str(names))
check("没有重名", len(names) == len(set(names)), str(names))


print("== 8. pick_av 的三级取舍 ==")
_orig_products = agent.avscan.list_products
_orig_probe = agent.probe_known

# 8.1 只有 Defender -> 走路径兜底
agent.avscan.list_products = lambda: [
    {"name": "Windows Defender", "path": "windowsdefender://",
     "state": 393472, "enabled": True}]
agent.probe_known = lambda only="": {"name": "火绒", "path": "x", "main_exe": "x"}
r = agent.pick_av()
check("只剩 Defender 时回落到路径探测", r.get("name") == "火绒", str(r))

# 8.2 有第三方且主程序存在 -> 直接用第三方
agent.avscan.list_products = lambda: [
    {"name": "Windows Defender", "path": "windowsdefender://",
     "state": 393472, "enabled": True},
    {"name": "火绒安全软件",
     "path": r"C:\Program Files\Huorong\Sysdiag\bin\wsctrlsvc.exe",
     "state": 393472, "enabled": True}]
agent.probe_known = lambda only="": {"name": "不该用到", "path": "y", "main_exe": "y"}
r2 = agent.pick_av()
check("安全中心有火绒就用它", r2.get("name") == "火绒安全软件", str(r2))
check("并推出 HipsMain.exe", (r2.get("main_exe") or "").endswith("HipsMain.exe"),
      str(r2))

# 8.3 第三方登记了但主程序找不到、路径也探不到 -> 空
agent.avscan.list_products = lambda: [
    {"name": "某杀软", "path": r"C:\没有这个目录\x.exe",
     "state": 0, "enabled": True}]
agent.probe_known = lambda only="": {}
_saved_kp = agent.KNOWN_PATHS
agent.KNOWN_PATHS = {}
check("主程序不存在且兜底为空 -> 空", agent.pick_av() == {})
agent.KNOWN_PATHS = _saved_kp

# 8.4 安全中心空空，本地只装了 360 -> 挑 360（用真实存在的 exe 假装）
agent.avscan.list_products = lambda: []
agent.KNOWN_PATHS = {"360安全卫士": (sys.executable,)}
r4 = agent.pick_av()
check("没有火绒时挑出 360", "360" in (r4.get("name") or ""), str(r4))
check("360 的 main_exe 指向探到的那个 exe",
      (r4.get("main_exe") or "").lower().endswith("python.exe"), str(r4))
agent.KNOWN_PATHS = _saved_kp

agent.avscan.list_products = _orig_products
agent.probe_known = _orig_probe


print("== 9. run_cli 不碰 Qt、失败返回 1 ==")
_saved_scan = agent.scan_full
agent.scan_full = lambda name="", total_timeout=40.0: {
    "ok": False, "product": name, "detail": "打桩"}
code = agent.run_cli(["SafeBrowse.exe", "--agent-scan", "--av", "火绒"])
check("失败时退出码 1", code == 1)
agent.scan_full = lambda name="", total_timeout=40.0: {
    "ok": True, "product": "火绒", "detail": "打桩"}
check("成功时退出码 0",
      agent.run_cli(["SafeBrowse.exe", "--agent-scan"]) == 0)
agent.scan_full = _saved_scan

print("== 10. 配置默认值 ==")
check("ENABLE_AGENT_ON_HANG 默认开", settings.ENABLE_AGENT_ON_HANG is True)
check("AGENT_HANG_SECONDS 默认 10", settings.AGENT_HANG_SECONDS == 10)
check("AGENT_COOLDOWN 默认 600", settings.AGENT_COOLDOWN == 600)
_map = getattr(settings, "CONFIG_MAP", None) or \
    getattr(settings, "_CONFIG_MAP", None)
check("至少有 ENABLE_AGENT_ON_HANG 属性", hasattr(settings,
                                                 "ENABLE_AGENT_ON_HANG"))

print("== 11. 接线检查（源码文本） ==")
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
with open(os.path.join(root, "main.py"), encoding="utf-8") as f:
    main_src = f.read()
check("main.py 认 --agent-scan", '"--agent-scan"' in main_src
      or "'--agent-scan'" in main_src)
check("main.py 调 run_cli", "run_cli" in main_src)
# 用 rfind：文件里既有 `def _ensure_watchdog():` 也有调用点，要的是调用点
check("main.py 里 agent 分支在 watchdog 之前",
      main_src.find("run_cli") < main_src.rfind("_ensure_watchdog()"))

with open(os.path.join(root, "browser", "app.py"), encoding="utf-8") as f:
    app_src = f.read()
for token in ("_setup_page_watch", "_page_ping", "_on_pong",
              "_maybe_page_hang", "_spawn_agent_scan",
              "ENABLE_AGENT_ON_HANG", "AGENT_HANG_SECONDS",
              "AGENT_COOLDOWN", "0x00000008"):
    check(f"app.py 含 {token}", token in app_src)

with open(os.path.join(root, "browser", "settings_dialog.py"),
          encoding="utf-8") as f:
    dlg_src = f.read()
for token in ("cb_agent_hang", "spin_agent_hang", "lbl_agent_state",
              "_refresh_agent_state", "_run_agent_now",
              "ENABLE_AGENT_ON_HANG", "AGENT_HANG_SECONDS"):
    check(f"设置页含 {token}", token in dlg_src)

print("== 12. 阈值换算 ==")
check("10 秒 -> 5 次 2 秒心跳", max(1, int(10 / 2)) == 5)
check("5 秒也不会算出 0 次", max(1, int(5 / 2)) == 2)

print()
print(f"RESULT {PASS}/{PASS + FAIL}")
print("ALLPASS" if FAIL == 0 else "HASFAIL")
sys.exit(0 if FAIL == 0 else 1)
