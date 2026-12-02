package com.zgs7157.safebrowse.core

import android.content.Context
import java.io.File
import java.security.MessageDigest
import java.util.zip.ZipFile

/**
 * 隔离区落地扫描：桌面版 shield/quarantine.py 的安卓移植。
 *
 * 只看三样东西 —— 指纹库、文件头与扩展名是否对得上、安装包结构完不完整。
 * 不做启发式打分，误报比漏报更劝退。
 */
object Quarantine {

    const val CLEAN = 0
    const val SUSPICIOUS = 1
    const val MALICIOUS = 2

    data class ScanResult(val level: Int, val reason: String) {
        val verdict: String
            get() = when (level) {
                MALICIOUS -> "malicious"
                SUSPICIOUS -> "suspicious"
                else -> "clean"
            }
    }

    private fun ba(vararg v: Int): ByteArray = ByteArray(v.size) { v[it].toByte() }

    private val MAGIC: Map<String, List<ByteArray>> = mapOf(
        "pdf" to listOf(ba(0x25, 0x50, 0x44, 0x46)),
        "png" to listOf(ba(0x89, 0x50, 0x4E, 0x47)),
        "jpg" to listOf(ba(0xFF, 0xD8, 0xFF)),
        "jpeg" to listOf(ba(0xFF, 0xD8, 0xFF)),
        "gif" to listOf(ba(0x47, 0x49, 0x46, 0x38)),
        "bmp" to listOf(ba(0x42, 0x4D)),
        "zip" to listOf(ba(0x50, 0x4B, 0x03, 0x04)),
        "apk" to listOf(ba(0x50, 0x4B, 0x03, 0x04)),
        "docx" to listOf(ba(0x50, 0x4B, 0x03, 0x04)),
        "xlsx" to listOf(ba(0x50, 0x4B, 0x03, 0x04)),
        "pptx" to listOf(ba(0x50, 0x4B, 0x03, 0x04)),
        "jar" to listOf(ba(0x50, 0x4B, 0x03, 0x04)),
        "doc" to listOf(ba(0xD0, 0xCF, 0x11, 0xE0)),
        "xls" to listOf(ba(0xD0, 0xCF, 0x11, 0xE0)),
        "ppt" to listOf(ba(0xD0, 0xCF, 0x11, 0xE0)),
        "rar" to listOf(ba(0x52, 0x61, 0x72, 0x21)),
        "7z" to listOf(ba(0x37, 0x7A, 0xBC, 0xAF)),
        "gz" to listOf(ba(0x1F, 0x8B, 0x08)),
        "mp4" to listOf(ba(0x66, 0x74, 0x79, 0x70)),
        "mp3" to listOf(ba(0x49, 0x44, 0x33))
    )

    private val MZ_FAKE_EXTS = setOf(
        "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv",
        "jpg", "jpeg", "png", "gif", "bmp", "webp", "mp4", "mp3", "avi", "mkv",
        "zip", "rar", "7z", "apk", "json", "xml", "html", "htm"
    )

    private val PE_EXTS_OK = setOf(
        "exe", "dll", "sys", "scr", "com", "ocx", "drv", "cpl", "msi", "pif", ""
    )

    @Volatile
    private var badHashes: Set<String>? = null

    private fun hashes(context: Context): Set<String> {
        badHashes?.let { return it }
        val set = HashSet<String>()
        runCatching {
            context.assets.open("bad_hashes.txt").bufferedReader().useLines { lines ->
                lines.forEach { line ->
                    val s = line.trim().lowercase()
                    if (s.length == 64 && !s.startsWith("#") && s.all { it in "0123456789abcdef" }) {
                        set.add(s)
                    }
                }
            }
        }
        badHashes = set
        return set
    }

    fun scan(context: Context, file: File): ScanResult {
        if (!file.isFile) return ScanResult(CLEAN, "")
        val ext = file.name.substringAfterLast('.', "").lowercase()

        // ① 指纹
        val sha = sha256(file)
        if (sha != null && hashes(context).contains(sha)) {
            return ScanResult(MALICIOUS, "命中已知恶意文件指纹")
        }

        // ② 文件头与扩展名
        val head = readHead(file, 8)
        if (head.isEmpty()) return ScanResult(SUSPICIOUS, "文件是空的")

        val isMz = head.size >= 2 && head[0] == 0x4D.toByte() && head[1] == 0x5A.toByte()
        if (isMz) {
            if (ext in MZ_FAKE_EXTS) {
                return ScanResult(MALICIOUS, "文件头是可执行程序，扩展名却写着 .$ext")
            }
            if (ext !in PE_EXTS_OK) {
                return ScanResult(SUSPICIOUS, "文件头是可执行程序，扩展名对不上（.$ext）")
            }
            // 正常的 exe，只记签名状态
            return ScanResult(CLEAN, if (peSigned(file)) "带数字签名" else "没有数字签名")
        }

        val expect = MAGIC[ext]
        if (expect != null && !matches(head, expect)) {
            return ScanResult(SUSPICIOUS, "文件头和 .$ext 对不上，可能被改过名")
        }

        // ③ 安装包结构
        if (ext == "apk" || ext == "xapk" || ext == "apks") {
            return checkApk(file)
        }
        return ScanResult(CLEAN, "")
    }

    private fun checkApk(file: File): ScanResult {
        val zip = runCatching { ZipFile(file) }.getOrNull()
            ?: return ScanResult(MALICIOUS, "不是完整的压缩包，安卓装不上")
        try {
            val names = zip.entries().asSequence().map { it.name }.toList()
            if (names.none { it == "AndroidManifest.xml" }) {
                return ScanResult(MALICIOUS, "压缩包里没有 AndroidManifest.xml，不是安卓安装包")
            }
            val dex = names.count { it.matches(Regex("classes\\d*\\.dex")) }
            if (dex == 0) {
                return ScanResult(SUSPICIOUS, "压缩包里没有 dex，装上也是空壳")
            }
            val hasV1 = names.any {
                it.startsWith("META-INF/") && Regex("(?i)\\.(RSA|DSA|EC)$").containsMatchIn(it)
            }
            val hasV2 = apkSigningBlock(file)
            if (!hasV1 && !hasV2) {
                return ScanResult(MALICIOUS, "没有签名，系统会拒绝安装")
            }
            return ScanResult(CLEAN, if (hasV2) "带 v2/v3 签名" else "带 v1 签名")
        } catch (e: Exception) {
            return ScanResult(SUSPICIOUS, "读取安装包结构出错：${e.message}")
        } finally {
            runCatching { zip.close() }
        }
    }

    /** 找 zip 尾部的 APK Signing Block 魔数，存在即说明有 v2 或 v3 签名。 */
    private fun apkSigningBlock(file: File): Boolean {
        val size = file.length()
        if (size < 128) return false
        val readLen = minOf(131072L, size).toInt()
        val buf = ByteArray(readLen)
        runCatching {
            java.io.RandomAccessFile(file, "r").use { raf ->
                raf.seek(size - readLen)
                raf.readFully(buf)
            }
        }.onFailure { return false }

        val magic = "APK Sig Block 42".toByteArray(Charsets.US_ASCII)
        var i = buf.size - magic.size
        while (i >= 0) {
            var same = true
            for (j in magic.indices) {
                if (buf[i + j] != magic[j]) { same = false; break }
            }
            if (same) return true
            i--
        }
        return false
    }

    private fun peSigned(file: File): Boolean {
        return runCatching {
            java.io.RandomAccessFile(file, "r").use { raf ->
                if (raf.length() < 0x40) return false
                val mz = ByteArray(0x40)
                raf.readFully(mz)
                if (mz[0] != 0x4D.toByte() || mz[1] != 0x5A.toByte()) return false
                val lfanew = (mz[0x3C].toInt() and 0xFF) or
                        ((mz[0x3D].toInt() and 0xFF) shl 8) or
                        ((mz[0x3E].toInt() and 0xFF) shl 16) or
                        ((mz[0x3F].toInt() and 0xFF) shl 24)
                raf.seek(lfanew.toLong())
                val pe = ByteArray(24 + 0x100)
                raf.readFully(pe)
                if (pe[0] != 0x50.toByte() || pe[1] != 0x45.toByte()) return false
                val opt = 24
                val magic = (pe[opt].toInt() and 0xFF) or ((pe[opt + 1].toInt() and 0xFF) shl 8)
                val dd = if (magic == 0x10B) 0x60 else 0x70
                val secSize = (pe[opt + dd + 32].toInt() and 0xFF) or
                        ((pe[opt + dd + 33].toInt() and 0xFF) shl 8) or
                        ((pe[opt + dd + 34].toInt() and 0xFF) shl 16) or
                        ((pe[opt + dd + 35].toInt() and 0xFF) shl 24)
                secSize > 0
            }
        }.getOrDefault(false)
    }

    private fun matches(head: ByteArray, expect: List<ByteArray>): Boolean {
        // mp4 的 ftyp 在第 4 字节（前面是 box 长度）
        if (expect.any { it.size == 4 && it[0] == 0x66.toByte() && it[1] == 0x74.toByte() }) {
            if (head.size < 8) return false
            return head[4] == 0x66.toByte() && head[5] == 0x74.toByte() &&
                    head[6] == 0x79.toByte() && head[7] == 0x70.toByte()
        }
        for (m in expect) {
            if (m.isEmpty() || head.size < m.size) continue
            var same = true
            for (i in m.indices) {
                if (head[i] != m[i]) { same = false; break }
            }
            if (same) return true
        }
        return false
    }

    private fun readHead(file: File, n: Int): ByteArray {
        return runCatching {
            java.io.RandomAccessFile(file, "r").use { raf ->
                val len = minOf(n.toLong(), raf.length()).toInt()
                val b = ByteArray(len)
                raf.readFully(b)
                b
            }
        }.getOrDefault(ByteArray(0))
    }

    fun sha256(file: File): String? = runCatching {
        val md = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buf = ByteArray(1 shl 16)
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                md.update(buf, 0, n)
            }
        }
        md.digest().joinToString("") { "%02x".format(it) }
    }.getOrNull()
}
