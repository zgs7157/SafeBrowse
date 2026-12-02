package com.zgs7157.safebrowse.ui

import android.content.Intent
import android.graphics.Color
import android.os.Bundle
import android.view.ViewGroup
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import com.zgs7157.safebrowse.core.IncidentLog

class LogActivity : AppCompatActivity() {

    private lateinit var list: LinearLayout

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#0B0E13"))
            setPadding(dp(18), dp(40), dp(18), dp(20))
        }

        val head = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = android.view.Gravity.CENTER_VERTICAL
        }
        head.addView(TextView(this).apply {
            text = "拦截记录"
            setTextColor(Color.parseColor("#E8EEF7"))
            setTextSize(android.util.TypedValue.COMPLEX_UNIT_SP, 20f)
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        })
        head.addView(Button(this).apply {
            text = "清空"
            setOnClickListener {
                IncidentLog.clear(this@LogActivity)
                render()
            }
        })
        head.addView(Button(this).apply {
            text = "分享"
            setOnClickListener {
                val report = IncidentLog.buildReport(this@LogActivity)
                startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).apply {
                    type = "text/plain"
                    putExtra(Intent.EXTRA_TEXT, report)
                }, "分享拦截记录"))
            }
        })
        root.addView(head)

        list = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(12), 0, 0)
        }
        root.addView(list)

        setContentView(ScrollView(this).apply { addView(root) })
        render()
    }

    private fun render() {
        list.removeAllViews()
        val items = IncidentLog.list()
        if (items.isEmpty()) {
            list.addView(TextView(this).apply {
                text = "还没有记录。"
                setTextColor(Color.parseColor("#5F6E82"))
                setTextSize(android.util.TypedValue.COMPLEX_UNIT_SP, 13f)
                setPadding(0, dp(20), 0, 0)
            })
            return
        }
        val colorOf = mapOf(
            "block" to Color.parseColor("#FF7B7B"),
            "quarantine" to Color.parseColor("#FFC46B"),
            "release" to Color.parseColor("#6FD79A"),
            "download" to Color.parseColor("#7C8EA8")
        )
        items.forEach { item ->
            val box = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(12), dp(10), dp(12), dp(10))
                setBackgroundColor(Color.parseColor("#12171F"))
            }
            box.addView(TextView(this).apply {
                text = "${item.time}  ·  ${IncidentLog.kindLabel(item.kind)}  ${item.category}"
                setTextColor(colorOf[item.kind] ?: Color.GRAY)
                setTextSize(android.util.TypedValue.COMPLEX_UNIT_SP, 11f)
            })
            box.addView(TextView(this).apply {
                text = item.target
                setTextColor(Color.parseColor("#D7E1EF"))
                setTextSize(android.util.TypedValue.COMPLEX_UNIT_SP, 13f)
                setPadding(0, dp(4), 0, 0)
            })
            if (item.reason.isNotEmpty()) {
                box.addView(TextView(this).apply {
                    text = item.reason
                    setTextColor(Color.parseColor("#7C8EA8"))
                    setTextSize(android.util.TypedValue.COMPLEX_UNIT_SP, 12f)
                    setPadding(0, dp(3), 0, 0)
                })
            }
            list.addView(box, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(8) })
        }
    }

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()
}
