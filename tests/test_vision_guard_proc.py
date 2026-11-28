# -*- coding: utf-8 -*-
"""画面守卫独立进程通信测试：真起进程，走本地 socket 收发"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from shield import vision, vision_guard  # noqa: E402

PASS = 0
FAIL = 0


def check(desc, cond, extra=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"[PASS] {desc}")
    else:
        FAIL += 1
        print(f"[FAIL] {desc}  {extra}")


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# ---------- 1. handle_request 纯函数（子进程里真正跑的判定）----------
skin_rgb = bytes([224, 172, 140]) * (32 * 18)
resp = vision_guard.handle_request({
    "seq": 7, "w": 32, "h": 18, "rgb": __import__("base64").b64encode(skin_rgb).decode(),
    "title": "香蕉直播 美女主播", "text": "百家乐 在线投注", "url": "https://x.example.net/",
})
check("handle_request 返回 seq", resp.get("seq") == 7, resp)
check("handle_request 判定封杀", resp.get("blocked") is True, resp)
check("handle_request 算出卖肤占比", resp.get("skin", 0) > 0.9, resp)

resp2 = vision_guard.handle_request({
    "seq": 8, "w": 32, "h": 18, "rgb": "",
    "title": "抖音-记录美好生活", "text": "色情 裸聊 直播间",
    "url": "https://www.douyin.com/live/1",
})
check("抖音请求被豁免", resp2.get("exempt") is True and resp2.get("blocked") is False, resp2)

# ---------- 2. 真进程 ----------
guard = vision_guard.VisionGuard(project_root=ROOT,
                                 exempt_words=["抖音", "douyin"],
                                 skin_threshold=0.35)
t0 = time.time()
ok = guard.start()
check("守护进程启动并连回", ok, guard.last_error)
check("启动耗时 < 12s", time.time() - t0 < 12, f"{time.time()-t0:.2f}s")
check("alive=True", guard.alive)

if ok:
    r = guard.judge("香蕉直播 福利视频 在线观看", "香蕉直播-首页",
                    "https://banana-live.example.net/room/1")
    check("进程判定香蕉直播封杀", bool(r and r.get("blocked")), r)
    check("进程返回 category=brand", bool(r and r.get("category") == "brand"), r)

    r = guard.judge("色情 裸聊 直播间 一对一大秀", "私密直播",
                    "https://zzz.example.net/live/9")
    check("进程判定色情直播封杀", bool(r and r.get("blocked")), r)

    r = guard.judge("今日要闻：多地降温", "新闻中心", "https://news.example.net/a")
    check("进程判定正常页放行", bool(r and not r.get("blocked")), r)

    r = guard.judge("色情 裸聊 直播间", "抖音直播",
                    "https://www.douyin.com/live/2")
    check("进程里抖音豁免生效", bool(r and r.get("exempt") and not r.get("blocked")), r)

    r = guard.judge("健身教学 直播 教练", "健身直播",
                    "https://fit.example.net/live", skin_rgb, 32, 18)
    check("进程里健身直播不误封", bool(r and not r.get("blocked")), r)

    check("帧计数递增", guard.frames >= 5, guard.frames)

    # 杀掉子进程后再判一次，应自动重启并继续工作
    pid0 = guard._proc.pid if guard._proc else 0
    try:
        guard._proc.kill()
    except Exception:  # noqa: BLE001
        pass
    time.sleep(0.6)
    r = guard.judge("香蕉直播 在线发牌", "香蕉", "https://b.example.net/")
    pid1 = guard._proc.pid if guard._proc else 0
    check("子进程被杀后自动重启", bool(r and pid1 and pid1 != pid0), f"{pid0}->{pid1}")

guard.stop()
time.sleep(0.4)
check("stop 后 alive=False", not guard.alive)
check("stop 后子进程已退出",
      guard._proc is None or guard._proc.poll() is not None)

print()
print(f"RESULT {PASS}/{PASS + FAIL} passed, {FAIL} failed")
print("ALLPASS" if FAIL == 0 else "HASFAIL")
sys.exit(0 if FAIL == 0 else 1)
