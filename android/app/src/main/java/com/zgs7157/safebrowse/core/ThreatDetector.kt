package com.zgs7157.safebrowse.core

/**
 * 判定引擎：桌面版 shield/detector.py 的安卓移植。
 *
 * 三件事：
 *   1. 站点判定 —— 域名库命中即拦，父域覆盖子域；
 *   2. 文件名判定 —— 双向文本控制符、双扩展名、尾部空格/点、控制字符；
 *   3. 下载类型判定 —— 安装包只隔离、脚本直接拒、镜像放行。
 *
 * 这里刻意不碰 android.net.Uri：纯字符串解析才能跑 JVM 单元测试。
 */
object ThreatDetector {

    const val ACT_ALLOW = "allow"
    const val ACT_QUARANTINE = "quarantine"
    const val ACT_BLOCK = "block"

    /** 双向文本控制符，`报告‮exe.pdf` 这类文件名覆盖就靠它们。 */
    private val RLO_CHARS = charArrayOf(
        '\u202A', '\u202B', '\u202C', '\u202D', '\u202E',
        '\u2066', '\u2067', '\u2068', '\u2069'
    )

    private val EXECUTABLE_EXTS = setOf(
        "exe", "msi", "msp", "bat", "cmd", "vbs", "vbe", "js", "jse",
        "wsf", "wsh", "ps1", "psm1", "scr", "com", "pif", "hta", "cpl", "jar"
    )

    /** 只隔离不硬拦：安装包和镜像，用户下它们是干正事。 */
    private val QUARANTINE_ONLY_EXTS = setOf("apk", "apks", "xapk", "apks", "exe", "msi", "iso", "img")

    private val SCRIPT_EXTS = setOf("bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh", "ps1", "psm1", "hta")

    private val DOC_EXTS = setOf(
        "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv",
        "jpg", "jpeg", "png", "gif", "bmp", "webp", "mp4", "mp3", "zip", "rar", "7z"
    )

    data class Verdict(
        val action: String,
        val level: Int,
        val reason: String,
        val category: String = ""
    )

    // ---------------- 站点判定 ----------------

    /** 判定一个 URL 指向的站点。level 0 放行 / 1 可疑 / 2 拦。 */
    fun checkUrl(url: String?, db: DomainDb?): Verdict {
        if (url.isNullOrBlank()) return Verdict(ACT_ALLOW, 0, "")
        val scheme = schemeOf(url)
        if (scheme != "http" && scheme != "https") {
            return Verdict(ACT_ALLOW, 0, "")
        }
        val host = hostOf(url) ?: return Verdict(ACT_ALLOW, 0, "")

        if (isTrusted(host)) return Verdict(ACT_ALLOW, 0, "")

        val flags = db?.matchHost(host) ?: 0
        if (flags == 0) return Verdict(ACT_ALLOW, 0, "")

        val category = when {
            flags and FLAG_ADULT != 0 -> "色情内容"
            flags and FLAG_GAMBLE != 0 -> "赌博网站"
            flags and FLAG_BAD != 0 -> "钓鱼 / 恶意站点"
            flags and FLAG_MANUAL != 0 -> "黑名单站点"
            else -> "风险站点"
        }
        return Verdict(ACT_BLOCK, 2, "$host 命中$category 情报库", category)
    }

    private val TRUSTED = setOf(
        "baidu.com", "bing.com", "google.com", "github.com", "stackoverflow.com",
        "microsoft.com", "mozilla.org", "wikipedia.org", "qq.com", "taobao.com",
        "jd.com", "zhihu.com", "bilibili.com", "weibo.com", "163.com", "sina.com.cn",
        "aliyun.com", "csdn.net", "doubao.com", "feishu.cn", "apple.com"
    )

    private fun isTrusted(host: String): Boolean {
        var h = host
        while (true) {
            if (TRUSTED.contains(h)) return true
            val dot = h.indexOf('.')
            if (dot < 0) return false
            h = h.substring(dot + 1)
        }
    }

    // ---------------- 文件名判定 ----------------

    /** 判定落地的文件名。返回 high（直接拒）/ mid（隔离）/ none。 */
    fun inspectFilename(nameRaw: String?): Pair<Int, String> {
        if (nameRaw.isNullOrEmpty()) return 0 to ""
        // 注意：这里不能先 trim，尾部空格本身就是伪装手法
        val raw = nameRaw

        for (ch in raw) {
            if (RLO_CHARS.contains(ch)) {
                return 2 to "文件名里藏着双向文本控制字符，真实扩展名被遮住了"
            }
        }
        for (ch in raw) {
            if (ch.code < 0x20) {
                return 2 to "文件名里有控制字符"
            }
        }

        // 尾部空格 / 点：Windows 落地时会被截断，用于绕过扩展名检查
        if (raw.endsWith(" ") || raw.endsWith(".")) {
            return 2 to "文件名以空格或点结尾，Windows 会截断后露出真实扩展名"
        }

        val name = raw.trim()

        val parts = name.split('.')
        if (parts.size >= 3) {
            val last = parts.last().lowercase()
            val second = parts[parts.size - 2].lowercase()
            if (last in EXECUTABLE_EXTS && second in DOC_EXTS) {
                return 2 to "双扩展名（.$second.$last），把可执行文件伪装成文档"
            }
        }

        if (parts.size >= 2) {
            val ext = parts.last().lowercase()
            if (ext.length > 5 && ext.length < 16 && ext !in DOC_EXTS && ext !in EXECUTABLE_EXTS) {
                // 超长扩展名，常见的钓鱼手法
                return 1 to "扩展名异常长（.$ext）"
            }
        }
        return 0 to ""
    }

    // ---------------- 下载判定 ----------------

    /**
     * 下载四层判定，顺序即优先级。
     * @param url 下载地址；@param filename 落地文件名（可能拿不到）；@param mime 服务器给的类型
     */
    fun checkDownload(url: String?, filename: String?, mime: String?, db: DomainDb?): Verdict {
        // ① 文件名伪装
        val (fnLevel, fnWhy) = inspectFilename(filename)
        if (fnLevel >= 2) {
            return Verdict(ACT_BLOCK, 2, fnWhy, "文件名伪装")
        }

        // ② 来源站点
        val src = checkUrl(url, db)
        if (src.level >= 2) {
            return Verdict(ACT_BLOCK, 2, "${src.reason}，它下发的文件一律拦", src.category)
        }

        // ③ 文件类型
        val name = filename ?: guessNameFromUrl(url)
        val ext = name.substringAfterLast('.', "").lowercase()

        if (ext in SCRIPT_EXTS) {
            return Verdict(ACT_BLOCK, 2, "脚本文件（.$ext），正常上网用不到，直接拒", "脚本下载")
        }
        if (ext in QUARANTINE_ONLY_EXTS) {
            return Verdict(
                ACT_QUARANTINE, 1,
                ".$ext 属于只隔离类型，先送隔离区扫描再放行", "安装包"
            )
        }
        if (fnLevel == 1) {
            return Verdict(ACT_QUARANTINE, 1, fnWhy, "文件名可疑")
        }
        if (src.level == 1) {
            return Verdict(ACT_QUARANTINE, 1, src.reason, src.category)
        }
        if (mime != null && mime.startsWith("application/vnd.android.package")) {
            return Verdict(ACT_QUARANTINE, 1, "服务器声明这是安卓安装包，先过隔离区", "安装包")
        }
        return Verdict(ACT_ALLOW, 0, "")
    }

    fun guessNameFromUrl(url: String?): String {
        if (url.isNullOrBlank()) return ""
        var path = url.substringAfter("://", url)
        path = path.substringAfter('/', "")
        path = path.substringBefore('?').substringBefore('#')
        val last = path.substringAfterLast('/')
        return runCatching { java.net.URLDecoder.decode(last, "UTF-8") }.getOrDefault(last)
    }

    /** 取 scheme，纯字符串，不依赖 Uri。 */
    fun schemeOf(url: String): String {
        val i = url.indexOf("://")
        if (i <= 0) return ""
        return url.substring(0, i).lowercase()
    }

    /** 取 host，纯字符串；IPv6 字面量返回 null（不查表）。 */
    fun hostOf(url: String): String? {
        val i = url.indexOf("://")
        val rest = if (i < 0) url else url.substring(i + 3)
        var auth = rest.substringBefore('/').substringBefore('?').substringBefore('#')
        if (auth.contains('@')) auth = auth.substringAfterLast('@')
        if (auth.startsWith("[")) return null
        auth = auth.substringBefore(':')
        auth = auth.trimEnd('.')
        if (auth.isEmpty()) return null
        return auth.lowercase()
    }

    const val FLAG_ADULT = 0x01
    const val FLAG_GAMBLE = 0x02
    const val FLAG_BAD = 0x04
    const val FLAG_MANUAL = 0x08
}
