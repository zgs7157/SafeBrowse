package com.zgs7157.safebrowse.ui

import android.graphics.Color
import android.os.Bundle
import android.view.ViewGroup
import android.widget.CompoundButton
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Switch
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import com.zgs7157.safebrowse.core.DomainDb
import com.zgs7157.safebrowse.core.SettingsStore

class SettingsActivity : AppCompatActivity() {

    private lateinit var prefs: SettingsStore

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        prefs = SettingsStore(this)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#0B0E13"))
            setPadding(dp(18), dp(40), dp(18), dp(24))
        }

        root.addView(header("防护开关"))

        switchRow(root, "启用安全防护", "总开关，关掉后所有判定都不生效", prefs.enabled) {
            prefs.enabled = it
        }
        switchRow(root, "拦截色情站点", "本地库 49.3 万条，父域覆盖子域", prefs.blockAdult) {
            prefs.blockAdult = it
        }
        switchRow(root, "拦截赌博站点", "本地库 4.5 千条，含空壳跳板页", prefs.blockGamble) {
            prefs.blockGamble = it
        }
        switchRow(root, "拦截钓鱼 / 恶意站点", "本地库 14.7 万条，来自 Phishing Army 等公开源", prefs.blockMalicious) {
            prefs.blockMalicious = it
        }

        root.addView(header("下载检疫"))
        switchRow(root, "启用下载检疫", "下载先落地到隔离区，扫完再放进下载目录", prefs.downloadShield) {
            prefs.downloadShield = it
        }
        switchRow(root, "安装包只隔离扫描", "apk / exe / iso 不直接拒，扫完再放行；关掉则直接拒", prefs.exeQuarantineOnly) {
            prefs.exeQuarantineOnly = it
        }

        root.addView(header("首页与搜索"))
        root.addView(editRow("首页地址", prefs.homeland) { prefs.homeland = it })
        root.addView(editRow("搜索前缀", prefs.searchPrefix) { prefs.searchPrefix = it })

        val db = DomainDb.peek()
        root.addView(TextView(this).apply {
            text = if (db == null) "情报库：加载中…" else "情报库：已载入 ${db.size} 条域名"
            setTextColor(Color.parseColor("#5F6E82"))
            setTextSize(android.util.TypedValue.COMPLEX_UNIT_SP, 12f)
            setPadding(0, dp(24), 0, 0)
        })

        setContentView(ScrollView(this).apply { addView(root) })
    }

    private fun header(t: String): TextView = TextView(this).apply {
        text = t
        setTextColor(Color.parseColor("#4C8DFF"))
        setTextSize(android.util.TypedValue.COMPLEX_UNIT_SP, 13f)
        setPadding(0, dp(20), 0, dp(8))
    }

    private fun switchRow(
        parent: LinearLayout,
        title: String,
        desc: String,
        checked: Boolean,
        onChange: (Boolean) -> Unit
    ) {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = android.view.Gravity.CENTER_VERTICAL
            setPadding(0, dp(10), 0, dp(10))
        }
        val col = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        col.addView(TextView(this).apply {
            text = title
            setTextColor(Color.parseColor("#E8EEF7"))
            setTextSize(android.util.TypedValue.COMPLEX_UNIT_SP, 15f)
        })
        col.addView(TextView(this).apply {
            text = desc
            setTextColor(Color.parseColor("#6B7688"))
            setTextSize(android.util.TypedValue.COMPLEX_UNIT_SP, 12f)
            setPadding(0, dp(3), 0, 0)
        })
        row.addView(col)
        row.addView(Switch(this).apply {
            isChecked = checked
            setOnCheckedChangeListener { _: CompoundButton, b: Boolean -> onChange(b) }
        })
        parent.addView(row)
    }

    private fun editRow(label: String, value: String, onSave: (String) -> Unit): LinearLayout {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(8), 0, dp(8))
        }
        box.addView(TextView(this).apply {
            text = label
            setTextColor(Color.parseColor("#9FB0C6"))
            setTextSize(android.util.TypedValue.COMPLEX_UNIT_SP, 12f)
        })
        box.addView(EditText(this).apply {
            setText(value)
            setSingleLine(true)
            setTextColor(Color.parseColor("#E8EEF7"))
            setTextSize(android.util.TypedValue.COMPLEX_UNIT_SP, 13f)
            setOnFocusChangeListener { _, hasFocus ->
                if (!hasFocus) onSave(text.toString().trim())
            }
        })
        return box
    }

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()
}
