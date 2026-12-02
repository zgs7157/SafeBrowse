package com.zgs7157.safebrowse.core

import android.content.Context
import java.io.ByteArrayOutputStream
import java.util.zip.GZIPInputStream

/**
 * 本地域名情报库。
 *
 * assets/domains.bin.gz 由 tools/build_domain_db.py 生成，约 64.5 万条。
 * 全量解压后一次性放进一个 ByteArray，配一张偏移表，用二分查找命中。
 * 不建 HashMap：64 万条 String 在低端机上要吃掉三四十兆，这里只占 13MB 左右。
 */
class DomainDb private constructor(
    private val data: ByteArray,
    private val offsets: IntArray
) {

    val size: Int get() = offsets.size

    /**
     * 命中返回标志位：1 色情 / 2 赌博 / 4 钓鱼恶意 / 8 内置黑名单；未命中返回 0。
     * 父域覆盖子域：a.b.evil.com 会依次退到 b.evil.com、evil.com 去查。
     */
    fun matchHost(hostIn: String): Int {
        if (hostIn.isEmpty()) return 0
        val cs = hostIn.lowercase().toCharArray()
        var start = 0
        var end = cs.size
        while (end > start && cs[end - 1] == '.') end--
        // 纯 IP 不查表
        if (looksLikeIp(cs, start, end)) return 0

        while (start < end) {
            val hit = lookupRange(cs, start, end)
            if (hit != 0) return hit
            var dot = -1
            for (i in start until end) {
                if (cs[i] == '.') { dot = i; break }
            }
            if (dot < 0) return 0
            start = dot + 1
        }
        return 0
    }

    /** 只查整串，不剥父域。给白名单这类精确匹配用。 */
    fun exact(hostIn: String): Int {
        val cs = hostIn.lowercase().toCharArray()
        var end = cs.size
        while (end > 0 && cs[end - 1] == '.') end--
        return lookupRange(cs, 0, end)
    }

    private fun lookupRange(c: CharArray, s: Int, e: Int): Int {
        val len = e - s
        if (len <= 0 || len > 253) return 0
        var lo = 0
        var hi = offsets.size - 1
        while (lo <= hi) {
            val mid = (lo + hi) ushr 1
            val off = offsets[mid]
            val dlen = (data[off + 1].toInt() and 0xFF) or ((data[off + 2].toInt() and 0xFF) shl 8)
            val cmp = compare(c, s, len, off + 3, dlen)
            if (cmp == 0) return data[off].toInt() and 0xFF
            if (cmp < 0) hi = mid - 1 else lo = mid + 1
        }
        return 0
    }

    private fun compare(c: CharArray, cs: Int, clen: Int, dpos: Int, dlen: Int): Int {
        val n = minOf(clen, dlen)
        for (i in 0 until n) {
            val a = c[cs + i].code
            val b = data[dpos + i].toInt() and 0xFF
            if (a != b) return a - b
        }
        return clen - dlen
    }

    private fun looksLikeIp(c: CharArray, s: Int, e: Int): Boolean {
        var digits = 0
        var dots = 0
        for (i in s until e) {
            val ch = c[i]
            if (ch == '.') dots++
            else if (ch in '0'..'9') digits++
            else return false
        }
        return digits > 0 && dots == 3
    }

    companion object {
        // 后缀不能是 .gz：aapt2 会把 assets 里的 .gz 自动解压并改名
        private const val ASSET = "domains.dat"

        @Volatile
        private var instance: DomainDb? = null

        fun get(context: Context): DomainDb =
            instance ?: synchronized(this) {
                instance ?: load(context.applicationContext).also { instance = it }
            }

        fun peek(): DomainDb? = instance

        private fun load(context: Context): DomainDb {
            val raw: ByteArray = GZIPInputStream(
                context.assets.open(ASSET), 1 shl 16
            ).use { input ->
                val out = ByteArrayOutputStream(1 shl 23)
                val buf = ByteArray(1 shl 16)
                while (true) {
                    val n = input.read(buf)
                    if (n <= 0) break
                    out.write(buf, 0, n)
                }
                out.toByteArray()
            }
            return parse(raw)
        }

        /** 解析解压后的字节，单独拿出来方便单元测试。 */
        fun parse(raw: ByteArray): DomainDb {
            require(raw.size > 8 && raw[0] == 'S'.code.toByte() && raw[1] == 'B'.code.toByte() &&
                    raw[2] == 'D'.code.toByte() && raw[3] == '1'.code.toByte()) {
                "域名库文件头不对"
            }
            val count = (raw[4].toInt() and 0xFF) or
                    ((raw[5].toInt() and 0xFF) shl 8) or
                    ((raw[6].toInt() and 0xFF) shl 16) or
                    ((raw[7].toInt() and 0xFF) shl 24)

            val offsets = IntArray(count)
            var pos = 8
            for (i in 0 until count) {
                offsets[i] = pos
                val len = (raw[pos + 1].toInt() and 0xFF) or ((raw[pos + 2].toInt() and 0xFF) shl 8)
                pos += 3 + len
            }
            return DomainDb(raw, offsets)
        }
    }
}
