package com.zgs7157.safebrowse

import android.annotation.SuppressLint
import android.content.Intent
import android.graphics.Color
import android.net.Uri
import android.os.Bundle
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.webkit.CookieManager
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.EditText
import android.widget.ImageButton
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.PopupMenu
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import com.zgs7157.safebrowse.core.DomainDb
import com.zgs7157.safebrowse.core.Downloader
import com.zgs7157.safebrowse.core.IncidentLog
import com.zgs7157.safebrowse.core.Quarantine
import com.zgs7157.safebrowse.core.SettingsStore
import com.zgs7157.safebrowse.core.ThreatDetector
import com.zgs7157.safebrowse.ui.BlockActivity
import com.zgs7157.safebrowse.ui.LogActivity
import com.zgs7157.safebrowse.ui.SettingsActivity
import java.io.ByteArrayInputStream

class MainActivity : AppCompatActivity() {

    private lateinit var prefs: SettingsStore
    private lateinit var web: WebView
    private lateinit var addr: EditText
    private lateinit var progress: ProgressBar
    private lateinit var titleBar: TextView
    private lateinit var menuBtn: View
    private var db: DomainDb? = null

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        prefs = SettingsStore(this)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#0E1116"))
        }

        root.addView(buildToolbar())
        root.addView(buildTitleBar())

        progress = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
            max = 100
            visibility = View.GONE
            progressTintList = android.content.res.ColorStateList.valueOf(Color.parseColor("#4C8DFF"))
        }
        root.addView(progress, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, dp(2)))

        web = WebView(this)
        root.addView(web, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))

        setContentView(root)
        configureWebView()

        Thread {
            db = DomainDb.get(applicationContext)
        }.start()

        web.loadUrl(intent?.getStringExtra("url") ?: prefs.homeland)
    }

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()

    private fun buildToolbar(): View {
        val bar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(8), dp(8), dp(8), dp(6))
            setBackgroundColor(Color.parseColor("#151A21"))
        }

        fun icon(res: Int, desc: String, onClick: () -> Unit): ImageButton =
            ImageButton(this).apply {
                setImageResource(res)
                contentDescription = desc
                background = null
                setColorFilter(Color.parseColor("#C9D4E3"))
                setPadding(dp(8), dp(8), dp(8), dp(8))
                layoutParams = LinearLayout.LayoutParams(dp(38), dp(38))
                setOnClickListener { onClick() }
            }

        bar.addView(icon(android.R.drawable.ic_media_previous, "后退") {
            if (web.canGoBack()) web.goBack()
        })
        bar.addView(icon(android.R.drawable.ic_popup_sync, "刷新") {
            web.reload()
        })

        addr = EditText(this).apply {
            hint = "输入网址或搜索"
            setSingleLine(true)
            setTextColor(Color.parseColor("#E8EEF7"))
            setHintTextColor(Color.parseColor("#6B7688"))
            setTextSize(android.util.TypedValue.COMPLEX_UNIT_SP, 13f)
            inputType = InputType.TYPE_TEXT_VARIATION_URI
            setPadding(dp(12), dp(6), dp(12), dp(6))
            setBackgroundColor(Color.parseColor("#0E1116"))
            layoutParams = LinearLayout.LayoutParams(0, dp(38), 1f).apply {
                marginStart = dp(6)
                marginEnd = dp(6)
            }
            setOnEditorActionListener { _, _, _ ->
                go(addr.text.toString())
                true
            }
            setOnFocusChangeListener { _, hasFocus ->
                if (hasFocus) selectAll()
            }
        }
        bar.addView(addr)

        bar.addView(icon(android.R.drawable.ic_menu_more, "菜单") { showMenu() }.also { menuBtn = it })
        return bar
    }

    private fun buildTitleBar(): View {
        titleBar = TextView(this).apply {
            setTextColor(Color.parseColor("#8FA0B8"))
            setTextSize(android.util.TypedValue.COMPLEX_UNIT_SP, 11f)
            setPadding(dp(12), dp(2), dp(12), dp(6))
            setSingleLine(true)
            text = ""
        }
        return titleBar
    }

    @SuppressLint("SetJavaScriptEnabled")
    private fun configureWebView() {
        val s = web.settings
        s.javaScriptEnabled = true
        s.domStorageEnabled = true
        s.databaseEnabled = true
        s.loadWithOverviewMode = true
        s.useWideViewPort = true
        s.setSupportZoom(true)
        s.builtInZoomControls = true
        s.displayZoomControls = false
        s.cacheMode = WebSettings.LOAD_DEFAULT
        s.mixedContentMode = WebSettings.MIXED_CONTENT_COMPATIBILITY_MODE
        s.userAgentString = s.userAgentString + " SafeBrowse/1.0"
        CookieManager.getInstance().setAcceptCookie(true)

        web.setBackgroundColor(Color.parseColor("#0E1116"))

        web.webChromeClient = object : WebChromeClient() {
            override fun onProgressChanged(view: WebView?, newProgress: Int) {
                progress.progress = newProgress
                progress.visibility = if (newProgress < 100) View.VISIBLE else View.GONE
            }

            override fun onReceivedTitle(view: WebView?, title: String?) {
                titleBar.text = title ?: ""
            }
        }

        web.webViewClient = object : WebViewClient() {

            override fun shouldOverrideUrlLoading(
                view: WebView,
                request: WebResourceRequest
            ): Boolean {
                val url = request.url.toString()
                if (!url.startsWith("http://") && !url.startsWith("https://")) {
                    return handleScheme(url)
                }
                val v = judge(url)
                if (v.action == ThreatDetector.ACT_BLOCK) {
                    showBlock(url, v.reason, v.category)
                    return true
                }
                return false
            }

            override fun shouldInterceptRequest(
                view: WebView,
                request: WebResourceRequest
            ): WebResourceResponse? {
                val url = request.url.toString()
                if (!url.startsWith("http://") && !url.startsWith("https://")) return null

                val v = judge(url)
                if (v.action != ThreatDetector.ACT_BLOCK) return null

                return if (request.isForMainFrame) {
                    IncidentLog.add(this@MainActivity, "block", url, v.reason, v.category)
                    htmlResponse(blockHtml(url, v.reason))
                } else {
                    // 页面里嵌的坏东西，直接给空响应，连提示都不用
                    emptyResponse()
                }
            }

            override fun onPageStarted(view: WebView?, url: String?, favicon: android.graphics.Bitmap?) {
                super.onPageStarted(view, url, favicon)
                addr.setText(url ?: "")
                addr.clearFocus()
            }
        }

        web.setDownloadListener { url, _, contentDisposition, mimetype, _ ->
            val nameFromHeader = parseFilename(contentDisposition)
            onDownload(url, nameFromHeader, mimetype)
        }
    }

    private fun judge(url: String): ThreatDetector.Verdict {
        if (!prefs.active()) return ThreatDetector.Verdict(ThreatDetector.ACT_ALLOW, 0, "")
        val v = ThreatDetector.checkUrl(url, db)
        if (v.action != ThreatDetector.ACT_BLOCK) return v

        val allowed = when (v.category) {
            "色情内容" -> prefs.blockAdult
            "赌博网站" -> prefs.blockGamble
            "钓鱼 / 恶意站点", "黑名单站点" -> prefs.blockMalicious
            else -> true
        }
        return if (allowed) v else ThreatDetector.Verdict(ThreatDetector.ACT_ALLOW, 0, "")
    }

    private fun onDownload(url: String, filename: String?, mime: String?) {
        if (!prefs.downloadShield) {
            Downloader.start(this, url, filename, mime)
            return
        }
        val v = ThreatDetector.checkDownload(url, filename, mime, db)
        // 用户把“安装包只隔离”关掉时，回退到直接拒
        if (v.action == ThreatDetector.ACT_QUARANTINE && !prefs.exeQuarantineOnly) {
            IncidentLog.add(this, "block", url, "${v.reason}（已关闭只隔离）", v.category)
            showBlock(url, "这个安装包按当前设置直接拒绝：${v.reason}", v.category)
            return
        }
        when (v.action) {
            ThreatDetector.ACT_BLOCK -> {
                IncidentLog.add(this, "block", filename ?: url, v.reason, v.category)
                showBlock(url, v.reason, v.category)
            }

            else -> {
                Toast.makeText(this, "开始下载，落盘后会先扫一遍", Toast.LENGTH_SHORT).show()
                Downloader.start(this, url, filename, mime)
            }
        }
    }

    private fun handleScheme(url: String): Boolean {
        return try {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
            true
        } catch (e: Exception) {
            false
        }
    }

    private fun showBlock(url: String, reason: String, category: String) {
        startActivity(
            Intent(this, BlockActivity::class.java)
                .putExtra("url", url)
                .putExtra("reason", reason)
                .putExtra("category", category)
        )
    }

    private fun go(input: String) {
        var t = input.trim()
        if (t.isEmpty()) return
        if (!t.startsWith("http://") && !t.startsWith("https://")) {
            t = if (t.contains(".") && !t.contains(" ")) {
                "https://$t"
            } else {
                prefs.searchPrefix + Uri.encode(t)
            }
        }
        val v = judge(t)
        if (v.action == ThreatDetector.ACT_BLOCK) {
            showBlock(t, v.reason, v.category)
            return
        }
        web.loadUrl(t)
    }

    private fun showMenu() {
        val popup = PopupMenu(this, menuBtn)
        popup.menu.add("设置").setOnMenuItemClickListener {
            startActivity(Intent(this, SettingsActivity::class.java))
            true
        }
        popup.menu.add("拦截记录").setOnMenuItemClickListener {
            startActivity(Intent(this, LogActivity::class.java))
            true
        }
        popup.menu.add("首页").setOnMenuItemClickListener {
            web.loadUrl(prefs.homeland)
            true
        }
        popup.menu.add("分享当前页").setOnMenuItemClickListener {
            val u = web.url
            if (u != null) {
                startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).apply {
                    type = "text/plain"
                    putExtra(Intent.EXTRA_TEXT, u)
                }, "分享"))
            }
            true
        }
        popup.show()
    }

    private fun parseFilename(cd: String?): String? {
        if (cd.isNullOrEmpty()) return null
        val star = Regex("filename\\*=UTF-8''([^;]+)", RegexOption.IGNORE_CASE).find(cd)
        if (star != null) {
            return runCatching { java.net.URLDecoder.decode(star.groupValues[1], "UTF-8") }.getOrNull()
        }
        val plain = Regex("filename=\"?([^\";]+)\"?", RegexOption.IGNORE_CASE).find(cd)
        return plain?.groupValues?.get(1)?.trim()
    }

    private fun htmlResponse(html: String): WebResourceResponse =
        WebResourceResponse(
            "text/html", "utf-8",
            ByteArrayInputStream(html.toByteArray(Charsets.UTF_8))
        ).apply {
            setStatusCodeAndReasonPhrase(200, "OK")
            setResponseHeaders(mapOf("Cache-Control" to "no-store"))
        }

    private fun emptyResponse(): WebResourceResponse =
        WebResourceResponse("text/plain", "utf-8", ByteArrayInputStream(ByteArray(0))).apply {
            setStatusCodeAndReasonPhrase(204, "No Content")
        }

    private fun blockHtml(url: String, reason: String): String {
        val safeUrl = url.replace("<", "&lt;")
        val safeReason = reason.replace("<", "&lt;")
        return """
<!DOCTYPE html>
<html lang="zh-CN"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>已拦截</title>
<style>
  :root { color-scheme: dark; }
  body { margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center;
         background:radial-gradient(circle at 50% 0%, #1b2432 0%, #0b0e13 70%);
         color:#e8eef7; font-family:-apple-system,"Noto Sans SC",sans-serif; padding:24px; box-sizing:border-box; }
  .card { width:100%; max-width:420px; background:rgba(21,26,33,.92); border:1px solid #24303f;
          border-radius:16px; padding:24px; box-shadow:0 12px 40px rgba(0,0,0,.5); }
  .badge { display:inline-block; font-size:12px; padding:4px 10px; border-radius:999px;
           background:rgba(255,86,86,.14); color:#ff7b7b; border:1px solid rgba(255,86,86,.35); }
  h1 { font-size:18px; margin:14px 0 8px; }
  p { font-size:13px; line-height:1.7; color:#9fb0c6; margin:6px 0; word-break:break-all; }
  .url { font-family:ui-monospace,Consolas,monospace; font-size:12px; color:#7c8ea8;
         background:#0e1116; border:1px solid #1e2836; border-radius:10px; padding:10px; margin-top:12px; }
  .btns { display:flex; gap:10px; margin-top:18px; }
  button { flex:1; padding:11px 0; border-radius:10px; border:1px solid #2b3a4d; font-size:14px;
           background:#161c25; color:#cfdaea; }
  button.primary { background:#2f6bff; border-color:#2f6bff; color:#fff; }
</style></head>
<body><div class="card">
  <span class="badge">SafeBrowse 已拦截</span>
  <h1>这个页面被本地情报库判定为风险站点</h1>
  <p>$safeReason</p>
  <div class="url">$safeUrl</div>
  <div class="btns">
    <button onclick="history.length>1?history.back():location.replace('about:blank')">返回上一页</button>
    <button class="primary" onclick="location.reload()">仍要尝试</button>
  </div>
</div></body></html>
""".trimIndent()
    }

    override fun onBackPressed() {
        if (web.canGoBack()) web.goBack() else super.onBackPressed()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        intent.getStringExtra("url")?.let { web.loadUrl(it) }
    }

    override fun onResume() {
        super.onResume()
        // 从设置页回来可能改了开关，顺手把域名库补载一次
        if (db == null) {
            Thread { db = DomainDb.get(applicationContext) }.start()
        }
    }

    override fun onDestroy() {
        runCatching {
            web.stopLoading()
            web.destroy()
        }
        super.onDestroy()
    }
}
