package app.myspoti.host.android

import android.webkit.WebView
import androidx.webkit.WebViewCompat
import androidx.webkit.WebViewFeature
import okhttp3.Call
import okhttp3.Callback
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.Response
import org.json.JSONObject
import java.io.IOException
import java.net.URI
import java.util.concurrent.TimeUnit

internal class LoginTransport(private val view: WebView, private val cookieJar: () -> android.webkit.CookieManager) {
    private val http = OkHttpClient.Builder().connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(20, TimeUnit.SECONDS).callTimeout(25, TimeUnit.SECONDS).followRedirects(false).build()

    fun install() {
        if (!WebViewFeature.isFeatureSupported(WebViewFeature.DOCUMENT_START_SCRIPT)) return
        WebViewCompat.addDocumentStartJavaScript(view, SCRIPT, setOf(ORIGIN))
    }

    private fun receive(raw: String) {
        val m = runCatching { JSONObject(raw) }.getOrNull() ?: return
        val url = m.optString("url")
        val method = m.optString("method")
        if (!allowed(method, url) || m.optString("body").length > 65_536) return
        val id = m.optInt("id", -1)
        val doc = m.optString("doc")
        val given = m.optJSONObject("headers") ?: JSONObject()
        val builder = Request.Builder().url(url)
            .header("User-Agent", view.settings.userAgentString)
            .header("Origin", ORIGIN)
            .header("Referer", view.url?.takeIf { it.startsWith("$ORIGIN/") } ?: "$ORIGIN/")
        for (key in given.keys()) {
            if (key.lowercase() in setOf("cookie", "host", "content-length", "x-requested-with", "user-agent", "origin", "referer")) continue
            val value = given.optString(key)
            if (value.isNotEmpty()) builder.header(key, value)
        }
        builder.header("X-Requested-With", "XMLHttpRequest")
        builder.header("Sec-Fetch-Site", "same-origin")
            .header("Sec-Fetch-Mode", "cors")
            .header("Sec-Fetch-Dest", "empty")
            .header("sec-ch-ua", m.optString("brands"))
            .header("sec-ch-ua-mobile", "?1")
            .header("sec-ch-ua-platform", "\"Android\"")
        cookieJar().getCookie(url)?.let { builder.header("Cookie", it) }
        val request = builder.post(m.optString("body").toRequestBody("application/json".toMediaType())).build()
        if (android.os.Build.VERSION.SDK_INT >= 34) {
            PlatformStack.fetch(view.context, url, method, request.headers, m.optString("body")) { code, headers, text, _, _ ->
                finish(id, doc, code, text, headers.filter { it.first.equals("set-cookie", true) }.map { it.second })
            }
            return
        }
        http.newCall(request).enqueue(object : Callback {
            override fun onFailure(call: Call, e: IOException) = finish(id, doc, 0, "", emptyList())
            override fun onResponse(call: Call, response: Response) {
                response.use { r ->
                    val text = runCatching { r.body.string() }.getOrElse { "" }
                    finish(id, doc, r.code, text, r.headers.values("set-cookie"))
                }
            }
        })
    }

    private fun finish(id: Int, doc: String, status: Int, body: String, cookies: List<String>) {
        view.post {
            cookies.forEach { cookieJar().setCookie(ORIGIN, it) }
            cookieJar().flush()
            AppLog.d("login transport code request -> $status")
            val reply = JSONObject().put("id", id).put("doc", doc).put("status", status).put("body", body)
            view.evaluateJavascript("window.__reveraLoginReply && window.__reveraLoginReply($reply)", null)
        }
    }

    companion object {
        private const val ORIGIN = "https://accounts.spotify.com"
        fun allowed(method: String, url: String): Boolean = runCatching {
            val u = URI(url)
            method == "POST" && u.scheme == "https" && u.host == "accounts.spotify.com" &&
                u.port in listOf(-1, 443) && u.userInfo == null &&
                u.path in listOf("/login/enterprise/discover", "/login/code/send", "/login/code/verify")
        }.getOrDefault(false)

        private val SCRIPT = """
            (function(){try{
            if(location.origin!=='https://accounts.spotify.com'||window.__reveraLogin)return;
            window.__reveraLogin=true;
            var mark=function(h){try{h.set('X-Requested-With','XMLHttpRequest');}catch(e){}};
            var hit=function(u){try{var x=new URL(u,location.href);return x.origin==='https://accounts.spotify.com'&&(x.pathname==='/login/enterprise/discover'||x.pathname==='/login/code/send');}catch(e){return false;}};
            if(typeof fetch==='function'){var of=fetch;window.fetch=function(input,init){try{var u=(typeof input==='string')?input:(input&&input.url);if(hit(u)){init=init||{};var h=new Headers((init.headers)||(input&&input.headers)||undefined);mark(h);init.headers=h;}}catch(e){}return of.apply(this,arguments);};}
            if(window.XMLHttpRequest){var open=XMLHttpRequest.prototype.open,set=XMLHttpRequest.prototype.setRequestHeader;XMLHttpRequest.prototype.open=function(m,u){this.__revera=hit(u);return open.apply(this,arguments);};XMLHttpRequest.prototype.setRequestHeader=function(k,v){if(this.__revera&&String(k).toLowerCase()==='x-requested-with')v='XMLHttpRequest';return set.call(this,k,v);};}
            }catch(e){}})();
        """.trimIndent()
    }
}
