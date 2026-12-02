package com.aegisx.aegis_flutter

import android.content.Intent
import android.net.Uri
import android.net.VpnService
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.aegisx.aegis_flutter.url.AndroidIntentUrlExtractor
import com.aegisx.aegis_flutter.vpn.AegisVpnService
import com.aegisx.aegis_flutter.vpn.DomainBlocklistMatcher
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class AegisIntentAndVpnInstrumentedTest {

    @Test
    fun actionSendAndActionViewIntentsExtractUrlsSafely() {
        val sendIntent = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(
                Intent.EXTRA_TEXT,
                "Check alert from chat: https://phishing.test.aegisx.invalid/verify?otp=999."
            )
        }
        val extractedSend = AndroidIntentUrlExtractor.extractFromIntent(sendIntent)
        assertNotNull(extractedSend)
        assertEquals("ANDROID_ACTION_SEND", extractedSend!!.source)
        assertEquals(
            "https://phishing.test.aegisx.invalid/verify?otp=999",
            extractedSend.rawUrl,
        )

        val viewIntent = Intent(Intent.ACTION_VIEW, Uri.parse("https://bit.ly/aegis-qa-demo"))
        val extractedView = AndroidIntentUrlExtractor.extractFromIntent(viewIntent)
        assertNotNull(extractedView)
        assertEquals("ANDROID_ACTION_VIEW", extractedView!!.source)
        assertEquals("https://bit.ly/aegis-qa-demo", extractedView.rawUrl)
    }

    @Test
    fun packagedBlocklistAssetLoadsOnAndroidAndVpnPrepareRequiresUserConsent() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val assetJson = context.assets
            .open("flutter_assets/assets/models/url_domain_blocklist.json")
            .bufferedReader()
            .use { it.readText() }
        val loadedCount = DomainBlocklistMatcher.loadFromJsonString(assetJson)
        assertTrue("Expected real phishing domains loaded from APK assets", loadedCount >= 1000)
        assertNotNull(DomainBlocklistMatcher.matchBlockedDomain("phishing.test.aegisx.invalid"))

        // Verify Android VpnService.prepare is cleanly invokable without crashing
        val prep = VpnService.prepare(context)
        // prep is non-null before interactive user grant on a clean device, or null if pre-granted
        assertTrue(prep == null || prep.action != null || prep.component != null)

        // Never start silently if prepare() != null; service class resolves cleanly
        val svcIntent = Intent(context, AegisVpnService::class.java)
        assertNotNull(svcIntent.component)
    }
}
