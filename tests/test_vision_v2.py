# -*- coding: utf-8 -*-
"""
画面判定 v1.6.2 新增规则测试

新增内容：
  · PG（PG Soft / PG 电子）关键词，按整词匹配，jpg / mp4 不会误命中
  · 「成人抖音」这类仿冒品牌必须被识别，且不能被「抖音」豁免词兜走
  · 黄赌混合（色情词 + 赌博词）
  · 画面重度裸露（肤色 > 55%）无需文字佐证
  · 裸露超阈值 + 任意色情/赌博/强直播迹象即可封（不再强制要求直播词）
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from shield import vision      # noqa: E402

PASS = 0
FAIL = 0


def case(name, expect_blocked, text="", title="", url="https://demo-site.com/",
         skin=0.0):
    global PASS, FAIL
    v = vision.judge(text, title, url, None, 0, 0, skin) if False else \
        vision.judge(text=text, title=title, url=url, skin=skin)
    good = (v.blocked == expect_blocked)
    if good:
        PASS += 1
        print(f"[PASS] {name} -> blocked={v.blocked} {v.category}")
    else:
        FAIL += 1
        print(f"[FAIL] {name} -> blocked={v.blocked} cat={v.category} reason={v.reason}")


THR = vision.DEFAULT_SKIN_THRESHOLD

# ---------- PG 关键词 ----------
case("PG电子 + 真人视讯 + 下注 -> 封", True,
     text="PG电子 真人视讯 百家乐 立即下注 首充送彩金")
case("PG SOFT 品牌名 -> 封", True, text="PG SOFT 电子游艺 老虎机 返水")
case("PG + 直播形态 -> 封", True, text="PG 直播 在线人数 房间号 打赏")
case("只有 jpg 后缀不该因 pg 命中", False,
     text="图片 gallery 相册 jpg 缩略图 摄影作品 展览")
case("mp4 视频列表不该因 pg 命中", False,
     text="视频合集 mp4 高清 下载 播放列表")
case("单页 article 之类不该命中", False, text="article page 文档 说明 目录")

# ---------- 仿冒抖音 ----------
case("成人抖音 -> 明牌封杀（不被豁免词兜走）", True,
     text="成人抖音 成人直播 美女主播 进入直播间")
case("正常抖音页面 -> 放行", False, text="抖音 记录美好生活 直播 关注", title="抖音-记录美好生活")
case("抖音域名 -> 放行", False, text="随便什么", url="https://www.douyin.com/")

# ---------- 黄赌混合 ----------
case("色情词 + 赌博词 -> 封", True, text="色情 裸聊 百家乐 下注")
case("只有色情词 + 直播 -> 封", True, text="色情 直播 主播 在线观看")
case("只有赌博词 + 下注 -> 封", True, text="赌博 博彩 下注 赔率")

# ---------- 视觉硬阈值 ----------
case("肤色 60% 无文字 -> 直接封", True, text="", skin=0.60)
case("肤色 60% 但健身场景 -> 放行", False, text="健身 瑜伽 教练 塑形", skin=0.60)
case("肤色 32% + 色情词（无直播词）-> 封", True, text="色情 成人视频", skin=0.32)
case("肤色 32% + 仅直播词 -> 封", True, text="直播间 在线人数", skin=0.32)
case("肤色 10% 无词 -> 放行", False, text="新闻 公告 首页", skin=0.10)
case("肤色 25% 未到阈值且无词 -> 放行", False, text="文章 目录", skin=0.25)

# ---------- 阈值本身 ----------
print(f"默认阈值 = {THR:.2f}，硬阈值 = {vision.HARD_SKIN_THRESHOLD:.2f}")
if THR == 0.30 and PASS > 0:
    PASS += 1
    print("[PASS] 默认肤色阈值已下调到 30%")
else:
    FAIL += 1
    print(f"[FAIL] 默认肤色阈值异常：{THR}")

print(f"\nRESULT {PASS}/{PASS + FAIL} passed, {FAIL} failed")
if FAIL == 0:
    print("ALLPASS")
sys.exit(0 if FAIL == 0 else 1)
