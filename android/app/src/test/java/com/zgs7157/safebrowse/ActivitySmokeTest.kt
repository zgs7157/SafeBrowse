package com.zgs7157.safebrowse

import android.widget.EditText
import android.widget.LinearLayout
import androidx.test.core.app.ApplicationProvider
import com.zgs7157.safebrowse.core.DomainDb
import com.zgs7157.safebrowse.ui.BlockActivity
import com.zgs7157.safebrowse.ui.LogActivity
import com.zgs7157.safebrowse.ui.SettingsActivity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * 界面冒烟：不连真机，用 Robolectric 在 JVM 上把每个 Activity 起一遍，
 * 确认布局代码不会一进页面就崩。
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class ActivitySmokeTest {

    @Test
    fun mainActivityStarts() {
        val controller = Robolectric.buildActivity(MainActivity::class.java).setup()
        val activity = controller.get()
        assertNotNull(activity)
        assertTrue(activity.isFinishing.not())
        controller.pause().stop().destroy()
    }

    @Test
    fun blockActivityStarts() {
        val intent = android.content.Intent(
            ApplicationProvider.getApplicationContext(),
            BlockActivity::class.java
        ).putExtra("url", "https://0-0.asia/x")
            .putExtra("reason", "命中色情内容情报库")
            .putExtra("category", "色情内容")
        val controller = Robolectric.buildActivity(BlockActivity::class.java, intent).setup()
        assertNotNull(controller.get())
        controller.pause().stop().destroy()
    }

    @Test
    fun settingsActivityStarts() {
        val controller = Robolectric.buildActivity(SettingsActivity::class.java).setup()
        assertNotNull(controller.get())
        controller.pause().stop().destroy()
    }

    @Test
    fun logActivityStarts() {
        val controller = Robolectric.buildActivity(LogActivity::class.java).setup()
        assertNotNull(controller.get())
        controller.pause().stop().destroy()
    }

    /** assets 里的域名库要能被真正读出来 —— 这条最容易在打包环节踩坑。 */
    @Test
    fun domainAssetLoads() {
        val ctx = ApplicationProvider.getApplicationContext<android.content.Context>()
        val db = DomainDb.get(ctx)
        assertEquals(645036, db.size)
        assertTrue(db.matchHost("0-0.asia") != 0)
    }
}
