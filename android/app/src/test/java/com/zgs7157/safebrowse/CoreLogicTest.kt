package com.zgs7157.safebrowse

import com.zgs7157.safebrowse.core.DomainDb
import com.zgs7157.safebrowse.core.ThreatDetector
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.util.zip.GZIPInputStream

/**
 * 纯逻辑单测：域名库解析、站点判定、文件名伪装、下载判定。
 * 跑法：gradlew testDebugUnitTest
 */
class CoreLogicTest {

    private val db: DomainDb by lazy {
        val f = File("src/main/assets/domains.dat")
        assertTrue("找不到 assets/domains.dat，先跑 tools/build_domain_db.py", f.exists())
        val raw = GZIPInputStream(f.inputStream()).use { it.readBytes() }
        DomainDb.parse(raw)
    }

    // ---------------- 域名库 ----------------

    @Test
    fun dbLoadsFullSize() {
        assertEquals(645036, db.size)
    }

    @Test
    fun dbHitsExactDomain() {
        // adult_hits.txt 第一条
        assertEquals(ThreatDetector.FLAG_ADULT, db.matchHost("0-0.asia"))
    }

    @Test
    fun dbParentCoversSubdomain() {
        val base = db.matchHost("0-0.asia")
        assertTrue(base != 0)
        assertEquals(base, db.matchHost("a.b.0-0.asia"))
        assertEquals(base, db.matchHost("a.b.0-0.asia."))
    }

    @Test
    fun dbMissesNormalSites() {
        assertEquals(0, db.matchHost("baidu.com"))
        assertEquals(0, db.matchHost("www.example.com"))
    }

    @Test
    fun dbSkipsIpLiteral() {
        assertEquals(0, db.matchHost("127.0.0.1"))
        assertEquals(0, db.matchHost("192.168.1.1"))
    }

    // ---------------- URL 解析 ----------------

    @Test
    fun hostParsing() {
        assertEquals("a.com", ThreatDetector.hostOf("https://a.com/x?y=1"))
        assertEquals("a.com", ThreatDetector.hostOf("http://user:pw@a.com:8080/x"))
        assertEquals("a.com", ThreatDetector.hostOf("a.com/path"))
        assertNull(ThreatDetector.hostOf("http://[::1]:80/"))
        assertEquals("https", ThreatDetector.schemeOf("https://a.com"))
        assertEquals("", ThreatDetector.schemeOf("a.com"))
    }

    // ---------------- 站点判定 ----------------

    @Test
    fun blocksBadSite() {
        val v = ThreatDetector.checkUrl("https://0-0.asia/x", db)
        assertEquals(ThreatDetector.ACT_BLOCK, v.action)
        assertTrue(v.reason.contains("色情"))
    }

    @Test
    fun allowsTrustedSite() {
        val v = ThreatDetector.checkUrl("https://github.com/zgs7157", db)
        assertEquals(ThreatDetector.ACT_ALLOW, v.action)
    }

    @Test
    fun allowsPlainSite() {
        val v = ThreatDetector.checkUrl("https://example.com", db)
        assertEquals(ThreatDetector.ACT_ALLOW, v.action)
    }

    @Test
    fun nonHttpSchemeAllowed() {
        val v = ThreatDetector.checkUrl("intent://x#Intent;end", db)
        assertEquals(ThreatDetector.ACT_ALLOW, v.action)
    }

    // ---------------- 文件名伪装 ----------------

    @Test
    fun detectRloTrick() {
        val (level, _) = ThreatDetector.inspectFilename("报告\u202Efdp.exe")
        assertEquals(2, level)
    }

    @Test
    fun detectDoubleExtension() {
        val (level, why) = ThreatDetector.inspectFilename("发票.pdf.exe")
        assertEquals(2, level)
        assertTrue(why.contains("双扩展名"))
    }

    @Test
    fun detectTrailingDot() {
        assertEquals(2, ThreatDetector.inspectFilename("setup.exe.").first)
        assertEquals(2, ThreatDetector.inspectFilename("setup.exe ").first)
    }

    @Test
    fun detectControlChar() {
        assertEquals(2, ThreatDetector.inspectFilename("set\u0001up.exe").first)
    }

    @Test
    fun normalNamesPass() {
        assertEquals(0, ThreatDetector.inspectFilename("photo.jpg").first)
        assertEquals(0, ThreatDetector.inspectFilename("安装包.apk").first)
        assertEquals(0, ThreatDetector.inspectFilename("setup.exe").first)
    }

    // ---------------- 下载判定 ----------------

    @Test
    fun apkGoesQuarantine() {
        val v = ThreatDetector.checkDownload(
            "https://example.com/app.apk", "app.apk", null, db
        )
        assertEquals(ThreatDetector.ACT_QUARANTINE, v.action)
    }

    @Test
    fun exeGoesQuarantine() {
        val v = ThreatDetector.checkDownload(
            "https://example.com/setup.exe", "setup.exe", null, db
        )
        assertEquals(ThreatDetector.ACT_QUARANTINE, v.action)
    }

    @Test
    fun isoGoesQuarantine() {
        val v = ThreatDetector.checkDownload(
            "https://example.com/win.iso", "win.iso", null, db
        )
        assertEquals(ThreatDetector.ACT_QUARANTINE, v.action)
    }

    @Test
    fun scriptIsBlocked() {
        val v = ThreatDetector.checkDownload(
            "https://example.com/run.bat", "run.bat", null, db
        )
        assertEquals(ThreatDetector.ACT_BLOCK, v.action)
    }

    @Test
    fun downloadFromBadSiteBlocked() {
        val v = ThreatDetector.checkDownload(
            "https://0-0.asia/photo.jpg", "photo.jpg", null, db
        )
        assertEquals(ThreatDetector.ACT_BLOCK, v.action)
        assertTrue(v.reason.contains("一律拦"))
    }

    @Test
    fun disguisedNameBlocked() {
        val v = ThreatDetector.checkDownload(
            "https://example.com/x", "发票.pdf.exe", null, db
        )
        assertEquals(ThreatDetector.ACT_BLOCK, v.action)
    }

    @Test
    fun plainZipAllowed() {
        val v = ThreatDetector.checkDownload(
            "https://example.com/data.zip", "data.zip", null, db
        )
        assertEquals(ThreatDetector.ACT_ALLOW, v.action)
    }

    @Test
    fun nameFromUrl() {
        assertEquals("a.apk", ThreatDetector.guessNameFromUrl("https://x.com/d/a.apk?t=1"))
        assertNotNull(ThreatDetector.guessNameFromUrl("https://x.com/d/"))
    }
}
