# -*- coding: utf-8 -*-
"""
内容守卫判定引擎（纯逻辑，无 Qt 依赖，可在独立进程里跑）

只做一件事：判断当前页面是不是「色情 / 赌博 类直播」，是就建议直接封杀。

输入三样东西：
  1. 页面标题
  2. 页面可见文本（首屏若干字）
  3. 画面肤色像素占比（由截图缩略图统计，见 skin_ratio）

判定顺序（先豁免、后封杀）：
  1. 豁免：页面归属抖音（域名/标题/正文出现豁免词）-> 一律放行
  2. 明牌站点特征（香蕉直播、蜜桃直播等）-> 封杀
  3. 色情词 + 直播特征 -> 封杀；色情词 >= 2 条单独也封
  4. 赌博词 + （直播特征 或 赌博词 >= 2 条）-> 封杀
  5. 画面裸露面积异常（肤色占比超阈值）+ 直播/色情特征 -> 封杀

说明：这是启发式判定，不做"证据链"，宁可错封也不放过（用户明确要求
"直接封杀，不留余地"）。误封可通过白名单与豁免词表调。
"""
import re
import unicodedata
from urllib.parse import urlparse

# ---------- 词表 ----------
# 色情/成人相关
SEX_TERMS = (
    "色情", "成人视频", "成人直播", "成人电影", "成人图库", "黄片", "毛片", "三级片",
    "裸聊", "裸体", "露点", "脱衣", "艳舞", "钢管舞", "大秀", "主播大秀", "裸舞",
    "私密秀", "私密直播", "福利视频", "福利姬", "福利直播", "深夜直播",
    "情色", "色播", "黄色网站", "成人网站", "艳照", "番号", "无码", "有码",
    "套图", "私房照", "性感写真", "福利图", "裸照", "偷拍",
    "约炮", "约啪", "援交", "一夜情", "楼凤", "外围女", "特殊服务", "上门服务",
    "性爱", "性服务", "做爱", "口交", "群交", "换妻", "调教", "性虐",
    "情趣内衣", "自慰", "开房视频", "偷拍视频", "迷奸", "萝莉", "正太",
    "学生妹", "兼职妹妹", "少妇", "御姐", "空姐直播",
    "porn", "porno", "nsfw", "onlyfans", "fansly", "chaturbate", "camgirl",
    "hentai", "xvideos", "xvideo", "pornhub", "xhamster", "sexcam",
    "stripchat", "livejasmin", "bongacams", "myfreecams", "brazzers",
    "realitykings", "bangbros", "naughtyamerica", "nudevideo",
)

# 赌博/博彩相关
GAMBLE_TERMS = (
    "赌博", "博彩", "赌场", "赌球", "私彩", "黑彩", "外围盘", "信用盘",
    "百家乐", "轮盘", "骰宝", "龙虎斗", "牛牛", "抢庄牛牛", "炸金花", "二八杠",
    "时时彩", "六合彩", "六合", "特码", "六肖", "平特", "快乐十分", "快乐8",
    "北京赛车", "极速赛车", "快三", "11选5", "pk10",
    "在线投注", "体育投注", "滚球", "让球盘", "赔率", "下注", "押注",
    "老虎机", "捕鱼达人", "电子游艺", "真人荷官", "真人视讯", "荷官", "发牌",
    "首存", "首充", "充值送", "送彩金", "彩金", "返水", "反水", "洗码",
    "提现秒到", "一元夺宝", "棋牌室", "德州扑克", "麻将馆",
    "mg电子", "pg电子", "jdb电子", "沙巴体育", "im体育", "亚博", "乐鱼", "开云",
    "pgsoft", "pgsoftgaming", "pg电子游艺", "pg娱乐", "pg游戏",
    "bet365", "1xbet", "sbobet", "dafabet", "12bet", "188bet", "betway",
    "bwin", "pinnacle", "toto", "togel", "judi",
    "casino", "baccarat", "roulette",
)

# 极短关键词：必须整词匹配，否则 jpg / mp4 / ag 之类会大面积误命中
# pg = PG Soft（PG 电子），博彩站最常挂的游戏供应商之一
SHORT_TERMS = ("pg",)

# 直播形态特征（只是辅助信号，单独命中不封）
LIVE_TERMS = (
    "直播", "直播间", "正在直播", "正在开播", "开播中", "在线观看", "在线看",
    "连麦", "打赏", "送礼物", "刷礼物", "房间号", "在线人数", "进入房间",
    "进入直播间", "主播", "关注主播", "加入粉丝团", "榜一大哥", "土豪榜",
    "live", "cam", "chatroom",
)

# 明牌站点/品牌特征：出现即封，不需要别的条件
BAN_BRANDS = (
    "香蕉直播", "蜜桃直播", "樱花直播", "番茄直播", "桃花直播", "彩虹直播",
    "夜色直播", "小红帽直播", "咪咪直播", "小妲己", "小蝴蝶", "杏吧",
    "麻豆传媒", "麻豆视频", "麻豆app", "swag直播", "91porn", "91视频", "91tv",
    "香蕉视频", "草莓视频", "草莓直播", "向日葵视频", "丝瓜视频", "快猫视频",
    "汤头条", "果冻传媒", "天美传媒", "星空传媒", "精东影业", "猫爪影像",
    "糖心vlog", "蜜桃影像", "皇家华人", "红杏直播", "黄瓜直播", "茄子直播",
    "绿豆直播", "向日葵直播", "桃花岛直播",
    "成人抖音", "抖音成人版", "成人版抖音", "成人快手", "快手成人版",
    "成人b站", "成人bilibili", "成人小红书", "成人直播app", "成人直播平台",
    "91短视频", "成人短视频", "onlyfans", "chaturbate", "stripchat",
    "新葡京", "澳门威尼斯人", "太阳城", "皇冠体育", "金沙娱乐", "银河娱乐",
    "pg电子", "pgsoft",
)

# 良性画面场景：肤色高但内容正常（健身、泳装、美妆等），用于排除视觉误判
SAFE_SCENE_TERMS = (
    "健身", "瑜伽", "普拉提", "健美", "体操", "游泳", "泳装", "潜水", "沙滩排球",
    "舞蹈教学", "广场舞", "芭蕾", "艺术", "雕塑", "画展", "人体艺术", "摄影展",
    "美妆", "化妆", "护肤", "医美", "皮肤科", "体检", "健康科普", "医学科普",
    "时装", "走秀", "服装", "内衣店", "哺乳", "育儿",
)

# 强直播信号：出现这些才说明是"直播形态"，单纯的"直播"二字（产品发布会、
# 新闻直播）不足以作为视觉判定的依据
STRONG_LIVE_TERMS = (
    "直播间", "正在直播", "正在开播", "开播中", "在线人数", "房间号",
    "进入房间", "进入直播间", "连麦", "打赏", "送礼物", "刷礼物",
    "主播", "榜一大哥", "土豪榜", "cam", "chatroom",
)

# 默认豁免词：页面属于抖音就整体放行（用户在抖音里刷到擦边内容不管）
DEFAULT_EXEMPT = ("抖音", "douyin")

# 判定权重
DEFAULT_SKIN_THRESHOLD = 0.30   # 画面肤色像素占比超过这个值算"裸露面积异常"
HARD_SKIN_THRESHOLD = 0.55      # 超过这个值直接封：整屏裸露人像，不需要任何文字佐证

# ---------- 空壳跳板页（v1.6.3）----------
# 黑产常见套路：落地域名只放一个 <script>，正文 0 字，真正内容用 iframe 从
# 另一个域名拉进来。「stpw.ltd」这类站就是这样——文字判定必然全部落空。
SHELL_TEXT_MAX = 40        # 主文档可见文字少于这个数，视为"壳"
SHELL_SKIN_FLOOR = 0.20    # 壳页 + 内嵌外域 iframe + 肤色超过这个比例，也封

# 正规嵌入式内容（播放器/地图/表单/验证码），不算跳板
EMBED_ALLOW = (
    "youtube.com", "youtu.be", "player.vimeo.com", "vimeo.com",
    "bilibili.com", "bilibili.tv", "acfun.cn", "ixigua.com",
    "v.qq.com", "qq.com", "youku.com", "iqiyi.com", "mgtv.com",
    "douyin.com", "kuaishou.com", "weibo.com", "zhihu.com",
    "huya.com", "douyu.com", "cc.163.com", "zhanqi.tv", "twitch.tv",
    "openstreetmap.org", "map.baidu.com", "amap.com", "google.com",
    "docs.google.com", "wjx.cn", "jinshuju.net", "typeform.com",
    "recaptcha.net", "hcaptcha.com", "cloudflare.com", "aliyun.com",
    "qcloud.com", "byteimg.com", "bdstatic.com",
)

# 常见子域前缀：出现这些不算"随机子域"
COMMON_SUB = frozenset("""
www m mm wap mobile m3 h5 web app api api2 api3 open openapi
player video videos v img image images pic pics static cdn res asset assets media
js css font fonts dl down download upload file files
mail smtp pop mx ns ns1 ns2 ns3 dns
dev test staging beta demo vip pay sso login auth id my user users account
news live blog shop mall store bbs forum t s u i w e o p
img1 img2 img3 cdn1 cdn2 cdn3 static1 static2 s1 s2 s3 m1 m2
data go link short url proxy gw gate
""".split())


_SPLIT_RE = re.compile(r"[\s\u200b-\u200f\u2060\u00ad·•・\-_/\\|,.，。:：;；!！?？'\"“”‘’()（）\[\]【】<>《》]+")


def normalize(text: str) -> str:
    """归一化：全角转半角、转小写、去掉空白与常见分隔符。
    这样 "香 蕉 直 播"、"香-蕉-直-播" 也能命中，简单的插字符规避就失效了。"""
    if not text:
        return ""
    s = unicodedata.normalize("NFKC", str(text)).lower()
    return _SPLIT_RE.sub("", s)


def _hits(terms, blob: str):
    return [t for t in terms if normalize(t) and normalize(t) in blob]


def _hits_short(terms, raw: str):
    """短词整词匹配：pg 只认独立出现的 PG（前后不能粘字母数字），
    避免 xxx.jpg / mp4 / page 之类被误伤。"""
    out = []
    low = unicodedata.normalize("NFKC", str(raw or "")).lower()
    for t in terms:
        if re.search(r"(?<![a-z0-9])" + re.escape(t) + r"(?![a-z0-9])", low):
            out.append(t)
    return out


def host_of(url: str) -> str:
    try:
        return (urlparse(url or "").hostname or "").lower()
    except ValueError:
        return ""


def is_random_sub(host: str) -> bool:
    """判断主机名是不是「随机串子域」，如 zxy28.iaqepi.cn。
    正规站的子域几乎都是 www / m / api / cdn / img 这类有意义的词。"""
    parts = (host or "").split(".")
    if len(parts) < 3:
        return False
    seg = parts[0]
    if seg == "www" and len(parts) >= 4:
        seg = parts[1]
    if seg in COMMON_SUB:
        return False
    if not re.fullmatch(r"[a-z0-9]{3,12}", seg):
        return False
    base = re.sub(r"\d+$", "", seg) or re.sub(r"^\d+", "", seg)
    if base and base in COMMON_SUB and len(base) <= 5:
        return False
    has_digit = any(c.isdigit() for c in seg)
    has_alpha = any(c.isalpha() for c in seg)
    if has_digit and has_alpha:
        return True
    return len(seg) >= 8 and has_alpha and not any(v in seg for v in ("a", "e", "i", "o", "u"))


def _embed_allowed(host: str) -> bool:
    h = (host or "").lower()
    return any(h == a or h.endswith("." + a) for a in EMBED_ALLOW)


class Verdict:
    """一次判定的结果。"""
    __slots__ = ("blocked", "exempt", "reason", "category",
                 "hits", "skin", "level")

    def __init__(self, blocked=False, exempt=False, reason="", category="",
                 hits=None, skin=0.0):
        self.blocked = blocked
        self.exempt = exempt
        self.reason = reason
        self.category = category      # exempt / brand / sex / gamble / visual / ""
        self.hits = list(hits or [])
        self.skin = float(skin)
        self.level = 2 if blocked else 0

    @property
    def signature(self) -> str:
        """同一页面反复命中的去重键"""
        return f"{self.category}|{','.join(self.hits[:3])}"

    def as_dict(self) -> dict:
        return {"blocked": self.blocked, "exempt": self.exempt,
                "reason": self.reason, "category": self.category,
                "hits": self.hits, "skin": round(self.skin, 4),
                "level": self.level}

    def __repr__(self):
        return (f"<Verdict blocked={self.blocked} cat={self.category} "
                f"skin={self.skin:.2f} hits={self.hits[:3]}>")


def judge(text: str = "", title: str = "", url: str = "",
          skin: float = 0.0, exempt_words=None,
          skin_threshold: float = DEFAULT_SKIN_THRESHOLD,
          frames=None, text_len=None, blob_doc: bool = False,
          frame: dict = None, img_count: int = 0) -> Verdict:
    """核心判定。返回 Verdict；blocked=True 表示应当立即封杀。

    frames   : 页面内嵌 iframe 的地址列表（用于识别空壳跳板页）
    text_len : 主文档可见文字长度（不给则用 len(text)）
    blob_doc : 主文档是 blob: 内存文档（v1.6.5，域名判定在这里天然失效）
    frame    : analyze_frame() 的产物（v1.6.7），带局部裸色块与裁黑边占比
    img_count: 视口内大图数量（v1.6.7），图片墙判定用
    """
    ex = tuple(exempt_words) if exempt_words else DEFAULT_EXEMPT
    skin = max(0.0, min(1.0, float(skin or 0.0)))
    host = host_of(url)

    # 1a) 豁免：域名就是抖音这类豁免站 -> 整体放行
    for w in ex:
        nw = normalize(w)
        if not nw:
            continue
        if nw in normalize(host):
            return Verdict(exempt=True, reason=f"豁免站点（{w}）", category="exempt",
                           skin=skin)

    raw = " ".join((title or "", text or ""))
    blob = normalize(raw)

    sex = _hits(SEX_TERMS, blob)
    gamb = _hits(GAMBLE_TERMS, blob) + _hits_short(SHORT_TERMS, raw)
    live = _hits(LIVE_TERMS, blob)
    brand = _hits(BAN_BRANDS, blob)
    scene = _hits(SAFE_SCENE_TERMS, blob)
    strong_live = _hits(STRONG_LIVE_TERMS, blob)

    # 2) 明牌站点特征 -> 直接封（必须早于正文豁免：
    #    「成人抖音」这类站名里含「抖音」，不能被豁免词兜走）
    if brand:
        return Verdict(True, reason=f"命中色情/赌博直播站点特征：{'、'.join(brand[:3])}",
                       category="brand", hits=brand, skin=skin)

    # 1b) 豁免：正文/标题里出现豁免词（普通抖音页面）-> 整体放行
    for w in ex:
        nw = normalize(w)
        if nw and nw in blob:
            return Verdict(exempt=True, reason=f"豁免关键词（{w}）", category="exempt",
                           skin=skin)

    # 3) 色情内容
    if sex and live:
        return Verdict(True,
                       reason=f"色情内容 + 直播形态（{'、'.join(sex[:2])} / {'、'.join(live[:2])}）",
                       category="sex", hits=sex + live, skin=skin)
    if len(sex) >= 2:
        return Verdict(True, reason=f"多项色情特征：{'、'.join(sex[:3])}",
                       category="sex", hits=sex, skin=skin)

    # 4) 赌博内容
    if gamb and (live or len(gamb) >= 2):
        tail = f" / {'、'.join(live[:2])}" if live else ""
        return Verdict(True,
                       reason=f"赌博内容 + 下注/直播特征（{'、'.join(gamb[:2])}{tail}）",
                       category="gamble", hits=gamb + live, skin=skin)

    # 4.1) 黄赌混合：色情词 + 赌博词（PG 电子这类平台最典型）-> 直接封
    if sex and gamb:
        return Verdict(True,
                       reason=f"黄赌混合站（{'、'.join(sex[:2])} + {'、'.join(gamb[:2])}）",
                       category="sex", hits=sex + gamb, skin=skin)

    # 5) 画面重度裸露：整屏人像，不需要任何文字佐证
    if skin >= HARD_SKIN_THRESHOLD and not scene:
        return Verdict(True,
                       reason=f"画面大面积裸露（肤色占比 {skin:.0%}，页面无健身/泳装等良性特征）",
                       category="visual", hits=[], skin=skin)

    # 5.2) 图片墙 / 图库（v1.6.7）：整屏平均被缩略图稀释，改看局部裸色块
    #      一屏十几张缩略图，每张裸图只占 1/10 面积，整屏平均永远到不了 30%，
    #      但按 8×5 网格切开，那一小块仍然是一整块裸色。
    if frame and not scene:
        try:
            max_cell = float(frame.get("max_cell") or 0.0)
            hot = int(frame.get("hot_cells") or 0)
            white = int(frame.get("white_cells") or 0)
        except (TypeError, ValueError):
            max_cell, hot, white = 0.0, 0, 0
        n_img = int(img_count or 0)
        if n_img >= 3 and hot >= 2 and max_cell >= 0.75:
            return Verdict(
                True,
                reason=(f"图库页：视口内 {n_img} 张大图，画面有 {hot} 块区域几乎全为"
                        f"裸露人像（单块最高 {max_cell:.0%}）"),
                category="visual", hits=[], skin=skin)
        if n_img >= 1 and white >= 3 and max_cell >= 0.90:
            return Verdict(
                True,
                reason=(f"画面多处整块裸露（{white} 块区域 ≥90%，最高 {max_cell:.0%}）"),
                category="visual", hits=[], skin=skin)

    # 5.3) 视频站：上下/左右黑边把整屏平均拉低，按有效画面重算
    #      三个前提缺一不可：画面里没有图片墙、裁掉的边带确实是黑的
    #      （平均亮度 <10 且占面积 ≥8%）、有效区露得多。少一个就可能是
    #      深色主题网站被误当成「有黑边」。
    if frame and not scene and int(img_count or 0) == 0:
        try:
            core = float(frame.get("skin_core") or 0.0)
            pad_frac = float(frame.get("pad_frac") or 0.0)
            pad_luma = float(frame.get("pad_luma") or 0.0)
        except (TypeError, ValueError):
            core, pad_frac, pad_luma = 0.0, 0.0, 0.0
        if (core >= 0.50 and core - skin >= 0.12
                and pad_frac >= 0.08 and pad_luma < 10):
            return Verdict(
                True,
                reason=(f"视频画面有效区裸露面积异常（裁掉 {pad_frac:.0%} 黑边后 "
                        f"{core:.0%}，整屏仅 {skin:.0%}）"),
                category="visual", hits=[], skin=skin)

    # 5.1) 画面裸露面积异常 + 任意色情/赌博/强直播迹象 -> 封
    if skin >= skin_threshold and not scene:
        clue = sex or gamb or strong_live
        if clue:
            what = "、".join(clue[:2])
            return Verdict(True,
                           reason=f"画面裸露面积异常（肤色占比 {skin:.0%}）+ {what}",
                           category="visual", hits=clue[:3], skin=skin)

    # 6) blob: 内存文档（v1.6.5）
    #    blob: 页面没有独立域名，纯靠内存里拼出来的 HTML 渲染，
    #    域名库/黑名单在这里天然失效，只能靠内容和画面说话。
    if blob_doc:
        clue = sex or gamb or brand or strong_live
        if clue:
            return Verdict(
                True,
                reason=f"blob: 内存文档承载 {'、'.join(clue[:3])}（无域名可查，按内容封杀）",
                category="blob", hits=clue[:3], skin=skin)
        if skin >= skin_threshold and not scene:
            return Verdict(
                True,
                reason=f"blob: 内存文档 + 画面裸露面积异常（肤色占比 {skin:.0%}）",
                category="blob", hits=[], skin=skin)
        if skin >= HARD_SKIN_THRESHOLD:
            return Verdict(
                True,
                reason=f"blob: 内存文档 + 整屏裸露（肤色占比 {skin:.0%}）",
                category="blob", hits=[], skin=skin)

    # 7) 空壳跳板页（v1.6.3）：主文档几乎没字，内容全由第三方 iframe 注入
    if frames:
        n = len((text or "").strip()) if text_len is None else int(text_len)
        if n <= SHELL_TEXT_MAX:
            ext = []
            for u in frames:
                fh = host_of(u) or (u or "").strip().lower()
                if not fh or _embed_allowed(fh):
                    continue
                if host and (fh == host or fh.endswith("." + host)):
                    continue
                ext.append(fh)
            if ext:
                rnd = [h for h in ext if is_random_sub(h)]
                if rnd:
                    return Verdict(
                        True,
                        reason=f"空壳跳板页（正文仅 {n} 字，内容由 {rnd[0]} 动态注入）",
                        category="shell", hits=rnd[:3], skin=skin)
                if skin >= SHELL_SKIN_FLOOR:
                    return Verdict(
                        True,
                        reason=(f"空壳跳板页（正文仅 {n} 字，内嵌 {ext[0]}，"
                                f"画面肤色占比 {skin:.0%}）"),
                        category="shell", hits=ext[:3], skin=skin)

    return Verdict(False, skin=skin)


def _is_skin(r: int, g: int, b: int) -> bool:
    """单像素肤色判定（YCbCr 窗口 + 亮度下限）。

    v1.6.7 把亮度下限从 50 放到 40、色度窗口略微放宽，
    为的是覆盖暗光直播与偏深肤色——原来这类画面统计出来接近 0。
    纯黑/深灰仍然排除（亮度或 Cr 落在窗口外）。
    """
    cb = 128 - 0.168736 * r - 0.331264 * g + 0.5 * b
    cr = 128 + 0.5 * r - 0.418688 * g - 0.081312 * b
    luma = 0.299 * r + 0.587 * g + 0.114 * b
    return 75 <= cb <= 128 and 132 <= cr <= 176 and luma > 40


def skin_ratio(rgb: bytes, width: int, height: int) -> float:
    """统计缩略图里肤色像素的占比（YCbCr 判定）。
    rgb 为 RGB888 连续字节，长度需 >= width*height*3；
    正常画面一般 < 0.15，整屏裸露人像常 > 0.40。"""
    if not rgb or width <= 0 or height <= 0:
        return 0.0
    total = min(width * height, len(rgb) // 3)
    if total <= 0:
        return 0.0
    hit = 0
    for i in range(total):
        j = i * 3
        if _is_skin(rgb[j], rgb[j + 1], rgb[j + 2]):
            hit += 1
    return hit / total


# v1.6.7：分块网格（8 列 × 5 行）
GRID_X = 8
GRID_Y = 5


def analyze_frame(rgb: bytes, width: int, height: int) -> dict:
    """一帧画面的多粒度统计，解决「整屏平均」被稀释的老问题。

    返回：
      skin        整屏平均肤色占比（老口径，保持兼容）
      skin_core   裁掉黑边后的有效画面占比（视频站黑边会把平均值拉低一半）
      max_cell    8×5 网格里单块最高的肤色占比
      hot_cells   肤色 ≥60% 的格子数
      white_cells 肤色 ≥82% 的格子数
      valid       这一帧是否可用

    为什么需要这些：
      图片墙一屏挂十几张缩略图，每张裸图只占屏幕 1/10，整屏平均永远到不了
      30% 阈值；但把它当作「局部」看，那一小块仍然是一整块裸色。
    """
    out = {"skin": 0.0, "skin_core": 0.0, "max_cell": 0.0, "hot_cells": 0,
           "white_cells": 0, "pad_frac": 0.0, "pad_luma": 0.0,
           "valid": False, "w": int(width), "h": int(height)}
    if not rgb or width <= 0 or height <= 0:
        return out
    need = width * height * 3
    if len(rgb) < need:
        return out

    def row_dark(y: int) -> bool:
        base = y * width * 3
        dark = 0
        for x in range(width):
            j = base + x * 3
            if 0.299 * rgb[j] + 0.587 * rgb[j + 1] + 0.114 * rgb[j + 2] < 14:
                dark += 1
        return dark >= width * 0.95

    def col_dark(x: int) -> bool:
        dark = 0
        for y in range(height):
            j = (y * width + x) * 3
            if 0.299 * rgb[j] + 0.587 * rgb[j + 1] + 0.114 * rgb[j + 2] < 14:
                dark += 1
        return dark >= height * 0.95

    # 上下黑边 / 左右黑边（16:9 视频、竖屏视频各占一种）
    # 阈值必须压在「真黑」上（亮度 < 14）：深色主题网站的 #111212 亮度约 18，
    # 否则整片深色背景会被当成黑边裁掉，有效区占比虚高，反过来误封正常站点。
    y0, y1 = 0, height
    while y0 < height and row_dark(y0):
        y0 += 1
    while y1 > y0 and row_dark(y1 - 1):
        y1 -= 1
    if (y1 - y0) < height * 0.5:        # 黑边吃掉一半以上，判定不可靠，放弃裁剪
        y0, y1 = 0, height
    x0, x1 = 0, width
    while x0 < width and col_dark(x0):
        x0 += 1
    while x1 > x0 and col_dark(x1 - 1):
        x1 -= 1
    if (x1 - x0) < width * 0.30:
        x0, x1 = 0, width

    cw = max(1, width // GRID_X)
    ch = max(1, height // GRID_Y)
    cell_hit = [0] * (GRID_X * GRID_Y)
    cell_tot = [0] * (GRID_X * GRID_Y)
    hit = core_hit = core_tot = 0
    pad_tot = pad_sum = 0

    for y in range(height):
        cy = min(GRID_Y - 1, y // ch)
        row = y * width
        in_core_y = y0 <= y < y1
        for x in range(width):
            j = (row + x) * 3
            r, g, b = rgb[j], rgb[j + 1], rgb[j + 2]
            s = _is_skin(r, g, b)
            cx = min(GRID_X - 1, x // cw)
            k = cy * GRID_X + cx
            cell_tot[k] += 1
            if s:
                hit += 1
                cell_hit[k] += 1
            if in_core_y and x0 <= x < x1:
                core_tot += 1
                if s:
                    core_hit += 1
            else:
                # 被裁掉的边带：记下面积和平均亮度，供上层确认「这真是黑边」
                pad_tot += 1
                pad_sum += 0.299 * r + 0.587 * g + 0.114 * b

    total = width * height
    out["skin"] = hit / total
    out["skin_core"] = (core_hit / core_tot) if core_tot else out["skin"]
    out["pad_frac"] = pad_tot / total
    out["pad_luma"] = (pad_sum / pad_tot) if pad_tot else 0.0
    ratios = [cell_hit[k] / cell_tot[k] for k in range(GRID_X * GRID_Y) if cell_tot[k]]
    out["max_cell"] = max(ratios) if ratios else 0.0
    out["hot_cells"] = sum(1 for r in ratios if r >= 0.60)
    out["white_cells"] = sum(1 for r in ratios if r >= 0.82)
    out["valid"] = True
    return out
