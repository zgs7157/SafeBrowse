package com.zgs7157.safebrowse.core

import android.content.Context
import org.json.JSONObject
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.CopyOnWriteArrayList

/**
 * 拦截与检疫留痕。
 *
 * files/logs/incidents.jsonl 追加写，内存里只留最近 300 条给界面看。
 */
object IncidentLog {

    data class Item(
        val time: String,
        val kind: String,     // block / quarantine / release / download
        val target: String,
        val reason: String,
        val category: String
    )

    private val recent = CopyOnWriteArrayList<Item>()
    private val fmt = SimpleDateFormat("MM-dd HH:mm:ss", Locale.CHINA)

    fun list(): List<Item> = recent.toList()

    @Synchronized
    fun add(context: Context, kind: String, target: String, reason: String, category: String = "") {
        val now = fmt.format(Date())
        val item = Item(now, kind, target, reason, category)
        recent.add(0, item)
        while (recent.size > 300) {
            recent.removeAt(recent.size - 1)
        }

        runCatching {
            val dir = File(context.filesDir, "logs").apply { mkdirs() }
            val f = File(dir, "incidents.jsonl")
            val json = JSONObject()
            json.put("ts", System.currentTimeMillis())
            json.put("kind", kind)
            json.put("target", target)
            json.put("reason", reason)
            json.put("category", category)
            f.appendText(json.toString() + "\n")
        }
    }

    fun clear(context: Context) {
        recent.clear()
        runCatching {
            File(File(context.filesDir, "logs"), "incidents.jsonl").delete()
        }
    }

    fun buildReport(context: Context): String {
        val items = recent
        val sb = StringBuilder()
        sb.append("SafeBrowse 安卓版 拦截记录\n")
        sb.append("共 ").append(items.size).append(" 条\n\n")
        items.forEach {
            sb.append(it.time).append("  [").append(kindLabel(it.kind)).append("]  ")
            sb.append(it.target)
            if (it.reason.isNotEmpty()) sb.append("\n    ").append(it.reason)
            sb.append("\n")
        }
        return sb.toString()
    }

    fun kindLabel(kind: String): String = when (kind) {
        "block" -> "拦截"
        "quarantine" -> "隔离"
        "release" -> "放行"
        "download" -> "下载"
        else -> kind
    }
}
