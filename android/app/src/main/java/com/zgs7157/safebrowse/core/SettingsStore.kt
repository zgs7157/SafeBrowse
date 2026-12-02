package com.zgs7157.safebrowse.core

import android.content.Context

/** 设置项，存 SharedPreferences。键名与桌面版保持一致，方便对拍。 */
class SettingsStore(context: Context) {

    private val sp = context.applicationContext
        .getSharedPreferences("safebrowse", Context.MODE_PRIVATE)

    var enabled: Boolean
        get() = sp.getBoolean("enable_shield", true)
        set(v) = sp.edit().putBoolean("enable_shield", v).apply()

    var blockAdult: Boolean
        get() = sp.getBoolean("block_adult", true)
        set(v) = sp.edit().putBoolean("block_adult", v).apply()

    var blockGamble: Boolean
        get() = sp.getBoolean("block_gamble", true)
        set(v) = sp.edit().putBoolean("block_gamble", v).apply()

    var blockMalicious: Boolean
        get() = sp.getBoolean("block_malicious", true)
        set(v) = sp.edit().putBoolean("block_malicious", v).apply()

    var downloadShield: Boolean
        get() = sp.getBoolean("enable_download_shield", true)
        set(v) = sp.edit().putBoolean("enable_download_shield", v).apply()

    var exeQuarantineOnly: Boolean
        get() = sp.getBoolean("exe_quarantine_only", true)
        set(v) = sp.edit().putBoolean("exe_quarantine_only", v).apply()

    var homeland: String
        get() = sp.getString("home_url", "https://www.bing.com") ?: "https://www.bing.com"
        set(v) = sp.edit().putString("home_url", v).apply()

    var searchPrefix: String
        get() = sp.getString(
            "search_prefix",
            "https://www.bing.com/search?q="
        ) ?: "https://www.bing.com/search?q="
        set(v) = sp.edit().putString("search_prefix", v).apply()

    /** 总开关关掉时，一切放行。 */
    fun active(): Boolean = enabled
}
