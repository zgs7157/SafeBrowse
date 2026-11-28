# -*- coding: utf-8 -*-
"""内容守卫判定引擎单测（纯逻辑，不拉起进程、不开窗口）"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from shield import vision  # noqa: E402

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


def J(text="", title="", url="https://foo-bar-baz.example.net/live", skin=0.0, **kw):
    return vision.judge(text=text, title=title, url=url, skin=skin, **kw)


# ---------- 1. 正常页面 ----------
v = J(text="今日要闻：多地降温，出行注意保暖。", title="新闻中心")
check("正常新闻页放行", not v.blocked and not v.exempt)
check("正常页 level=0", v.level == 0)

# ---------- 2. 明牌站点 ----------
v = J(text="香蕉直播 美女主播 在线观看")
check("香蕉直播 -> 封杀", v.blocked and v.category == "brand", v)
check("香蕉直播 reason 带站名", "香蕉直播" in v.reason, v.reason)

v = J(text="蜜桃直播 24小时不打烊")
check("蜜桃直播 -> 封杀", v.blocked and v.category == "brand", v)

v = J(text="新葡京娱乐场 真人荷官 在线发牌")
check("新葡京 -> 封杀", v.blocked, v)

# ---------- 3. 色情 + 直播 ----------
v = J(text="裸聊直播间 一对一私密视频 主播在线")
check("色情+直播 -> 封杀", v.blocked and v.category == "sex", v)

v = J(text="在线观看 成人视频 福利视频 每天更新")
check("成人视频+在线观看 -> 封杀", v.blocked, v)

v = J(text="约炮 援交 全套服务")
check("多项色情词（无直播）-> 封杀", v.blocked and v.category == "sex", v)

v = J(text="口交")
check("单个色情词无直播 -> 不封（避免误伤）", not v.blocked, v)

# ---------- 4. 赌博 + 直播 ----------
v = J(text="百家乐 真人荷官 在线投注 首存送彩金")
check("百家乐+荷官 -> 封杀", v.blocked and v.category == "gamble", v)

v = J(text="时时彩 六合彩 稳赚计划")
check("多项赌博词 -> 封杀", v.blocked and v.category == "gamble", v)

v = J(text="体育彩票 开奖结果查询")
check("单个赌博词（正规体彩）无直播 -> 不封", not v.blocked, v)

v = J(text="老虎机 捕鱼达人 电子游艺 充值秒到", title="XX电游")
check("老虎机+游艺 -> 封杀", v.blocked, v)

# ---------- 5. 抖音豁免 ----------
v = J(text="色情 裸聊 直播 在线观看", title="抖音-记录美好生活",
      url="https://www.douyin.com/live/123")
check("抖音域名 -> 豁免", v.exempt and not v.blocked, v)

v = J(text="香蕉直播 百家乐", title="抖音直播广场",
      url="https://www.douyin.com/live/1")
check("抖音标题 -> 豁免（即使含明牌词）", v.exempt and not v.blocked, v)

v = J(text="抖音 直播 色情", title="", url="https://aaa.bbb.example.net/x")
check("正文出现抖音 -> 豁免", v.exempt and not v.blocked, v)

v = J(text="色情 裸聊", title="某站", url="https://douyin.example.net/x")
check("域名含 douyin -> 豁免", v.exempt, v)

v = J(text="色情 裸聊 直播", title="", url="https://aa.example.net/",
      exempt_words=["荔枝", "lizhi"])
check("自定义豁免词不命中时照常封", v.blocked, v)

# ---------- 6. 画面（肤色）----------
v = J(text="美女主播 直播间 在线", skin=0.55)
check("裸露占比高+直播 -> 封（visual）", v.blocked and v.category in ("visual", "sex"), v)

v = J(text="", title="", skin=0.70)
check("裸露占比 70% 无文字 -> 直接封（v1.6.2 硬阈值）", v.blocked, v)

v = J(text="", title="", skin=0.40)
check("裸露占比 40% 未到硬阈值、无文字 -> 不单独封", not v.blocked, v)

v = J(text="健身教学 直播 教练 动作示范", skin=0.45)
check("健身直播高肤色 -> 不封（无性内容词）", not v.blocked, v)

v = J(title="产品发布会 直播", skin=0.05)
check("低肤色直播 -> 不封", not v.blocked, v)

v = J(text="成人视频 在线观看", skin=0.5)
check("色情词+高肤色 -> 封", v.blocked, v)

# ---------- 7. 规避手法 ----------
v = J(text="香 蕉 直 播 福 利")
check("插空格规避 -> 仍封", v.blocked and v.category == "brand", v)

v = J(text="香-蕉-直-播")
check("插连字符规避 -> 仍封", v.blocked, v)

v = J(text="香\u200b蕉\u200b直\u200b播")
check("插零宽字符规避 -> 仍封", v.blocked, v)

v = J(text="ＢＥＴ３６５ 体育投注 滚球")
check("全角英文 -> 仍封", v.blocked, v)

# ---------- 8. 边界 ----------
v = J()
check("空输入放行", not v.blocked and not v.exempt)

d = v.as_dict()
check("as_dict 字段齐全",
      set(d) >= {"blocked", "exempt", "reason", "category", "hits", "skin", "level"})

check("归一化去分隔符", vision.normalize("抖音 · Live") == "抖音live")
check("归一化全角转半角", vision.normalize("ＢＥＴ３６５") == "bet365")

# ---------- 9. 肤色统计 ----------
w, h = 8, 8
skin_px = bytes([224, 172, 140]) * (w * h)
r = vision.skin_ratio(skin_px, w, h)
check("纯肤色图占比 > 0.9", r > 0.9, f"r={r:.3f}")

black = bytes([0, 0, 0]) * (w * h)
check("纯黑图占比 = 0", vision.skin_ratio(black, w, h) == 0.0)

white = bytes([255, 255, 255]) * (w * h)
check("纯白图占比 ≈ 0", vision.skin_ratio(white, w, h) < 0.05,
      f"r={vision.skin_ratio(white, w, h):.3f}")

half = bytes([224, 172, 140]) * (w * h // 2) + bytes([20, 20, 20]) * (w * h // 2)
r = vision.skin_ratio(half, w, h)
check("半肤色图占比 ≈ 0.5", 0.45 <= r <= 0.55, f"r={r:.3f}")

check("空字节返回 0", vision.skin_ratio(b"", 8, 8) == 0.0)
check("尺寸非法返回 0", vision.skin_ratio(skin_px, 0, 8) == 0.0)

print()
print(f"RESULT {PASS}/{PASS + FAIL} passed, {FAIL} failed")
print("ALLPASS" if FAIL == 0 else "HASFAIL")
sys.exit(0 if FAIL == 0 else 1)
