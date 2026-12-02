package com.zgs7157.safebrowse.core

import android.content.ContentValues
import android.content.Context
import android.os.Build
import android.os.Environment
import android.os.Handler
import android.os.Looper
import android.provider.MediaStore
import android.widget.Toast
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import java.io.File
import java.net.HttpURLConnection
import java.net.URL

/**
 * 下载：先落地到应用自己的隔离区，扫完再决定去向。
 *
 * 不用系统 DownloadManager —— 它下完就直接进公共目录了，中间没有插手的机会，
 * 而“下完再扫”正是这套东西存在的理由。
 */
object Downloader {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val main = Handler(Looper.getMainLooper())

    private const val MAX_BYTES = 800L * 1024 * 1024

    fun quarantineDir(context: Context): File {
        val base = context.getExternalFilesDir(null) ?: context.filesDir
        return File(base, "quarantine").apply { mkdirs() }
    }

    fun start(context: Context, url: String, rawName: String?, mime: String?) {
        val app = context.applicationContext
        val name = safeName(rawName ?: ThreatDetector.guessNameFromUrl(url) ?: "")
        if (name.isEmpty()) {
            toast(context, "拿不到文件名，已取消下载")
            return
        }
        IncidentLog.add(app, "download", name, "开始下载：$url")

        scope.launch {
            val dir = quarantineDir(app)
            val tmp = File(dir, name)
            try {
                download(url, tmp)
                val res = Quarantine.scan(app, tmp)
                when (res.level) {
                    Quarantine.MALICIOUS -> {
                        val blocked = File(dir, "$name.blocked")
                        runCatching { tmp.renameTo(blocked) }
                        IncidentLog.add(app, "block", name, res.reason, "落地扫描")
                        toast(context, "已拦截：$name（${res.reason}）")
                    }

                    Quarantine.SUSPICIOUS -> {
                        IncidentLog.add(app, "quarantine", name, res.reason, "落地扫描")
                        toast(context, "已隔离待查：$name（${res.reason}）")
                    }

                    else -> {
                        val saved = saveToPublic(app, tmp, name)
                        IncidentLog.add(
                            app, "release", name,
                            if (res.reason.isEmpty()) "检疫通过" else "检疫通过，${res.reason}",
                            "放行"
                        )
                        toast(context, "检疫通过，已保存到下载目录：$name")
                        if (saved) runCatching { tmp.delete() }
                    }
                }
            } catch (e: Exception) {
                runCatching { tmp.delete() }
                IncidentLog.add(app, "download", name, "下载失败：${e.message}")
                toast(context, "下载失败：${e.message}")
            }
        }
    }

    private fun download(url: String, out: File) {
        var current = url
        var redirects = 0
        while (true) {
            val conn = (URL(current).openConnection() as HttpURLConnection).apply {
                instanceFollowRedirects = false
                connectTimeout = 20000
                readTimeout = 30000
                setRequestProperty("User-Agent", UA)
                setRequestProperty("Accept", "*/*")
            }
            val code = conn.responseCode
            if (code in 300..399) {
                val loc = conn.getHeaderField("Location")
                conn.disconnect()
                if (loc.isNullOrEmpty() || ++redirects > 5) throw IllegalStateException("重定向过多")
                current = URL(URL(current), loc).toString()
                continue
            }
            if (code !in 200..299) {
                conn.disconnect()
                throw IllegalStateException("HTTP $code")
            }
            val total = conn.contentLengthLong
            if (total > MAX_BYTES) {
                conn.disconnect()
                throw IllegalStateException("文件超过 800MB，不自动下载")
            }
            conn.inputStream.use { input ->
                out.outputStream().use { output ->
                    val buf = ByteArray(1 shl 16)
                    var done = 0L
                    while (true) {
                        val n = input.read(buf)
                        if (n <= 0) break
                        done += n
                        if (done > MAX_BYTES) throw IllegalStateException("文件超过 800MB")
                        output.write(buf, 0, n)
                    }
                }
            }
            conn.disconnect()
            return
        }
    }

    /** 复制到公共下载目录，返回是否成功。 */
    private fun saveToPublic(context: Context, src: File, name: String): Boolean {
        return runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                val values = ContentValues().apply {
                    put(MediaStore.Downloads.DISPLAY_NAME, name)
                    put(MediaStore.Downloads.MIME_TYPE, mimeOf(name))
                    put(MediaStore.Downloads.IS_PENDING, 1)
                }
                val resolver = context.contentResolver
                val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                    ?: return false
                resolver.openOutputStream(uri)?.use { out ->
                    src.inputStream().use { it.copyTo(out) }
                } ?: return false
                values.clear()
                values.put(MediaStore.Downloads.IS_PENDING, 0)
                resolver.update(uri, values, null, null)
                true
            } else {
                @Suppress("DEPRECATION")
                val dir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
                dir.mkdirs()
                var target = File(dir, name)
                var i = 1
                while (target.exists()) {
                    val base = name.substringBeforeLast('.', name)
                    val ext = name.substringAfterLast('.', "")
                    target = File(dir, if (ext.isEmpty()) "$base($i)" else "$base($i).$ext")
                    i++
                }
                src.copyTo(target, overwrite = false)
                true
            }
        }.getOrDefault(false)
    }

    private fun mimeOf(name: String): String = when (name.substringAfterLast('.', "").lowercase()) {
        "apk" -> "application/vnd.android.package-archive"
        "pdf" -> "application/pdf"
        "zip" -> "application/zip"
        "jpg", "jpeg" -> "image/jpeg"
        "png" -> "image/png"
        "mp4" -> "video/mp4"
        "mp3" -> "audio/mpeg"
        else -> "application/octet-stream"
    }

    private fun safeName(raw: String): String {
        var n = raw.trim().replace('\\', '_').replace('/', '_')
        n = n.replace(Regex("[\\u0000-\\u001f\\u202a-\\u202e\\u2066-\\u2069]"), "")
        if (n.length > 120) {
            val ext = n.substringAfterLast('.', "")
            val base = n.substringBeforeLast('.', n).take(100)
            n = if (ext.isEmpty()) base else "$base.$ext"
        }
        return n.trim()
    }

    private fun toast(context: Context, msg: String) {
        main.post { Toast.makeText(context, msg, Toast.LENGTH_LONG).show() }
    }

    private const val UA =
        "Mozilla/5.0 (Linux; Android 14; Pixel 7) AppleWebKit/537.36 " +
                "(KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36 SafeBrowse/1.0"
}
