package com.zgs7157.safebrowse.ui

import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.view.Gravity
import android.view.ViewGroup
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity

/** 拦截提示页（原生），比塞一个 HTML 更稳，也不怕被页面脚本干扰。 */
class BlockActivity : AppCompatActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val url = intent.getStringExtra("url") ?: ""
        val reason = intent.getStringExtra("reason") ?: "命中本地风险情报库"
        val category = intent.getStringExtra("category") ?: ""

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#0B0E13"))
            setPadding(dp(20), dp(48), dp(20), dp(24))
        }

        val badge = TextView(this).apply {
            text = if (category.isEmpty()) "  已拦截  " else "  $category · 已拦截  "
            setTextColor(Color.parseColor("#FF7B7B"))
            setTextSize(android.util.TypedValue.COMPLEX_UNIT_SP, 12f)
            background = GradientDrawable().apply {
                cornerRadius = dp(30).toFloat()
                setColor(Color.parseColor("#2A1619"))
                setStroke(dp(1), Color.parseColor("#7A2A2E"))
            }
            setPadding(dp(12), dp(6), dp(12), dp(6))
        }
        root.addView(badge, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT))

        root.addView(TextView(this).apply {
            text = "这个页面被本地情报库拦下了"
            setTextColor(Color.parseColor("#E8EEF7"))
            setTextSize(android.util.TypedValue.COMPLEX_UNIT_SP, 20f)
            setPadding(0, dp(18), 0, dp(10))
        })

        root.addView(TextView(this).apply {
            text = reason
            setTextColor(Color.parseColor("#9FB0C6"))
            setTextSize(android.util.TypedValue.COMPLEX_UNIT_SP, 14f)
        })

        val urlBox = TextView(this).apply {
            text = url
            setTextColor(Color.parseColor("#7C8EA8"))
            setTextSize(android.util.TypedValue.COMPLEX_UNIT_SP, 12f)
            setPadding(dp(12), dp(12), dp(12), dp(12))
            background = GradientDrawable().apply {
                cornerRadius = dp(10).toFloat()
                setColor(Color.parseColor("#12171F"))
                setStroke(dp(1), Color.parseColor("#1E2836"))
            }
        }
        root.addView(urlBox, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        ).apply { topMargin = dp(16) })

        root.addView(TextView(this).apply {
            text = "判定依据是本地离线域名库，不上传你的浏览记录。\n如果确认这个站点没问题，可以在设置里关掉对应的拦截项。"
            setTextColor(Color.parseColor("#5F6E82"))
            setTextSize(android.util.TypedValue.COMPLEX_UNIT_SP, 12f)
            setPadding(0, dp(18), 0, 0)
        })

        root.addView(android.view.View(this), LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))

        root.addView(Button(this).apply {
            text = "返回"
            setTextColor(Color.WHITE)
            background = GradientDrawable().apply {
                cornerRadius = dp(12).toFloat()
                setColor(Color.parseColor("#2F6BFF"))
            }
            setOnClickListener { finish() }
        }, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, dp(48)).apply { topMargin = dp(20) })

        val scroll = ScrollView(this).apply { addView(root) }
        setContentView(scroll)
    }

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()
}
