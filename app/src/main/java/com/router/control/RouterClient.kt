package com.router.control

import okhttp3.ConnectionSpec
import okhttp3.Cookie
import okhttp3.CookieJar
import okhttp3.HttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.TlsVersion
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URLEncoder
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

enum class ErrKind { UNREACHABLE, AUTH, SESSION, REFUSED, UNSUPPORTED, OTHER }

class RouterError(val kind: ErrKind, msg: String, cause: Throwable? = null) : Exception(msg, cause)

private const val UA =
    "Mozilla/5.0 (Linux; Android 14; Mobile) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122 Mobile Safari/537.36"

private val FORM = "application/x-www-form-urlencoded; charset=UTF-8".toMediaType()

private fun buildHttp(jar: CookieJar): OkHttpClient {
    val tm = object : X509TrustManager {
        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
        override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
    }
    val ctx = SSLContext.getInstance("TLS")
    ctx.init(null, arrayOf<TrustManager>(tm), SecureRandom())
    val legacy = ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS)
        .tlsVersions(TlsVersion.TLS_1_2, TlsVersion.TLS_1_1, TlsVersion.TLS_1_0)
        .allEnabledCipherSuites()
        .build()
    return OkHttpClient.Builder()
        .cookieJar(jar)
        .connectTimeout(6, TimeUnit.SECONDS)
        .readTimeout(20, TimeUnit.SECONDS)
        .writeTimeout(20, TimeUnit.SECONDS)
        .retryOnConnectionFailure(false)
        // redirects are followed by hand so every hop is in the log with its scheme and host
        .followRedirects(false)
        .followSslRedirects(false)
        .sslSocketFactory(ctx.socketFactory, tm)
        .hostnameVerifier { _, _ -> true }
        .connectionSpecs(listOf(legacy, ConnectionSpec.CLEARTEXT))
        .build()
}

/**
 * Talks to a ZTE home gateway (ZXHN H188A family) the way its own web page does.
 *
 * Two firmware families exist on these boxes:
 *  - LUA   : /?_type=loginData&_tag=login_entry -> {"sess_token":..}, then menuView/menuData tags.
 *  - LEGACY: GET / -> _sessionTOKEN, logintoken_lua.lua salt, then common_page/<tag>.
 *
 * The firmware keeps the session on its side and wants it handed back on every call: as the
 * _sessionTOKEN query parameter, or a header, or a form field, depending on the build. Which one
 * works is discovered once, per session, and then used for every request. A session that still
 * dies is re-opened once and the request repeated, so one dropped session is not a dead end.
 */
class ZteClient(hostIn: String, private val user: String, private val pass: String) {

    enum class Mode { LUA, LEGACY }
    enum class Tok { QUERY, HEADER, BODY, NONE }

    var mode: Mode = Mode.LUA
        private set
    var tokMode: Tok = Tok.QUERY
        private set

    /** scheme://host, pinned once and used for every request of the session. */
    var base: String = ""
        private set

    private var host: String = hostIn.trim()
        .removePrefix("http://").removePrefix("https://")
        .trimEnd('/').substringBefore('/')

    private var sessionToken = ""
    private var tmpToken = ""
    private var blockStyle = 0
    private var reauthing = false
    private var loginCount = 0

    private val jar = LogJar()
    private val http = buildHttp(jar)

    private inner class LogJar : CookieJar {
        private val store = LinkedHashMap<String, Cookie>()

        override fun saveFromResponse(url: HttpUrl, cookies: List<Cookie>) {
            synchronized(store) {
                for (c in cookies) {
                    store[c.name] = c
                    Diag.add("   cookie: ${c.name}=${clip(c.value, 40)}  (${c.domain}${c.path})")
                }
            }
        }

        override fun loadForRequest(url: HttpUrl): List<Cookie> =
            synchronized(store) { store.values.toList() }

        fun dump(): String = synchronized(store) {
            if (store.isEmpty()) "مفيش" else store.values.joinToString("; ") { it.name + "=" + clip(it.value, 40) }
        }

        fun clear() = synchronized(store) { store.clear() }
    }

    private data class Resp(val code: Int, val body: String, val url: String)

    // ---------------------------------------------------------------- small helpers

    private fun enc(s: String) = URLEncoder.encode(s, "UTF-8")

    private fun clip(s: String, n: Int): String {
        val one = s.replace("\r", " ").replace("\n", " ⏎ ").replace("\t", " ")
        return if (one.length <= n) one else one.substring(0, n) + "…(${s.length})"
    }

    private fun schemeOf(u: String) = u.substringBefore("://", "http")

    private fun hostOf(u: String) = u.substringAfter("://", u).substringBefore('/')

    private fun join(p: String): String =
        if (p.startsWith("http")) p else base + (if (p.startsWith("/")) p else "/$p")

    private fun token(): String = if (tmpToken.isNotEmpty()) tmpToken else sessionToken

    private fun withTok(url: String, t: Tok): String {
        if (t != Tok.QUERY) return url
        val v = token()
        if (v.isEmpty()) return url
        if (url.contains("_sessionTOKEN=")) return url
        return url + (if (url.contains('?')) "&" else "?") + "_sessionTOKEN=" + enc(v)
    }

    /** The password itself never reaches the log; only enough of the hash to see it was made. */
    private fun mask(body: String): String =
        body.replace(Regex("(Password=)([^&]{0,8})[^&]*"), "$1$2…")
            .replace(Regex("(KeyPassphrase=)[^&]*"), "$1…")

    // ---------------------------------------------------------------- one request

    private fun send(
        method: String,
        path: String,
        body: String? = null,
        extra: List<Pair<String, String>> = emptyList(),
        referer: String = "/",
        t: Tok = tokMode
    ): Resp {
        var url = withTok(join(path), t)
        var verb = method
        var payload = body
        var hop = 0
        while (true) {
            val b = Request.Builder()
                .url(url)
                .header("User-Agent", UA)
                .header("Accept", "*/*")
                .header("Referer", join(referer))
                .header("X-Requested-With", "XMLHttpRequest")
            if (verb != "GET") b.header("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
            for ((k, v) in extra) b.header(k, v)
            if (t == Tok.HEADER && token().isNotEmpty()) b.header("_sessionTOKEN", token())
            b.method(verb, payload?.toRequestBody(FORM))

            Diag.add("→ $verb $url")
            Diag.add("   scheme=${schemeOf(url)} host=${hostOf(url)} نمط الرمز=$t")
            if (extra.isNotEmpty()) Diag.add("   headers: " + extra.joinToString(", ") { it.first + "=" + clip(it.second, 24) })
            Diag.add("   cookies: " + jar.dump())
            if (payload != null) Diag.add("   body(${payload.length}B): " + mask(payload))

            val started = System.currentTimeMillis()
            val r = try {
                http.newCall(b.build()).execute()
            } catch (e: Exception) {
                Diag.add("   ✖ فشل الاتصال: ${e.javaClass.simpleName}: ${e.message}")
                throw RouterError(ErrKind.UNREACHABLE, "الاتصال بالراوتر اتقطع (${e.message ?: e.javaClass.simpleName})", e)
            }
            val code = r.code
            val ct = r.header("Content-Type") ?: ""
            val loc = r.header("Location")
            val text = try { r.body?.string().orEmpty() } catch (e: Exception) { "" }
            r.close()

            Diag.add("← $code (${System.currentTimeMillis() - started} ms) ${text.length}B $ct")
            if (text.isNotEmpty()) Diag.add("   body: " + clip(text, 700))
            Diag.add("   cookies now: " + jar.dump())

            Zte.tmpToken(text)?.let { fresh ->
                if (fresh != tmpToken) {
                    tmpToken = fresh
                    Diag.add("   رمز صفحة جديد (${fresh.length} حرف) — هستخدمه في الطلبات الجاية")
                }
            }

            if (code in 300..399 && loc != null) {
                val next = if (loc.startsWith("http")) loc else base + (if (loc.startsWith("/")) loc else "/$loc")
                Diag.add("   ↪ تحويل $code إلى $next")
                if (schemeOf(next) != schemeOf(url) || hostOf(next) != hostOf(url)) {
                    Diag.add("   ⚠ التحويل غيّر البروتوكول/العنوان — بثبّت على ${schemeOf(next)}://${hostOf(next)}")
                    base = schemeOf(next) + "://" + hostOf(next)
                }
                url = withTok(next, t)
                if (code != 307 && code != 308) {
                    verb = "GET"
                    payload = null
                }
                if (++hop > 5) throw RouterError(ErrKind.OTHER, "الراوتر بيعمل تحويلات كتير على نفس الصفحة")
                continue
            }
            return Resp(code, text, url)
        }
    }

    private fun get(path: String, referer: String = "/", t: Tok = tokMode): String {
        val r = send("GET", path, null, emptyList(), referer, t)
        if (r.code !in 200..299) throw RouterError(ErrKind.OTHER, "الراوتر رد بـ ${r.code} على $path")
        return r.body
    }

    private fun postRaw(path: String, body: String, check: Boolean = false, referer: String = "/", t: Tok = tokMode): String {
        val extra = if (check) listOf("Check" to Zte.sha256(body)) else emptyList()
        val r = send("POST", path, body, extra, referer, t)
        if (r.code !in 200..299) throw RouterError(ErrKind.OTHER, "الراوتر رد بـ ${r.code} على الحفظ")
        return r.body
    }

    private fun post(path: String, fields: List<Pair<String, String>>, check: Boolean = false): String =
        postRaw(path, fields.joinToString("&") { enc(it.first) + "=" + enc(it.second) }, check)

    // ---------------------------------------------------------------- connect

    fun reachable(): Boolean {
        val name = host.substringBefore(':')
        val explicit = host.substringAfter(':', "").toIntOrNull()
        val ports = if (explicit != null) listOf(explicit) else listOf(443, 80)
        for (port in ports) {
            try {
                Socket().use { it.connect(InetSocketAddress(name, port), 1500) }
                Diag.add("الراوتر بيرد على المنفذ $port")
                return true
            } catch (_: Exception) {
                Diag.add("مفيش رد على المنفذ $port")
            }
        }
        return false
    }

    fun connect() {
        Diag.clear()
        Diag.add("=== محاولة دخول · $host · المستخدم=$user · طول الباسورد=${pass.length} ===")
        if (!reachable()) {
            throw RouterError(ErrKind.UNREACHABLE, "مش لاقي الراوتر على $host. اتأكد إنك متوصل بواي فاي البيت.")
        }
        if (base.isEmpty()) pickScheme()

        var last: Throwable? = null
        for (m in listOf(Mode.LUA, Mode.LEGACY)) {
            mode = m
            tokMode = Tok.QUERY
            jar.clear()
            sessionToken = ""
            tmpToken = ""
            Diag.add("— بجرب عيلة $m على $base")
            try {
                if (m == Mode.LUA) loginLua() else loginLegacy()
            } catch (e: RouterError) {
                if (e.kind == ErrKind.AUTH) throw e
                Diag.add("✖ دخول $m ما كملش: ${e.message}")
                last = e
                continue
            }
            val failed = try {
                probeRead()
                null
            } catch (e: Throwable) {
                e
            }
            if (failed == null) {
                Diag.add("✔ الجلسة شغالة: $m · الرمز بينفع بنمط $tokMode · العنوان $base")
                return
            }
            Diag.add("✖ الدخول على $m نجح بس أول قراءة فشلت: ${failed.message}")
            last = failed
        }
        throw RouterError(
            ErrKind.SESSION,
            "الراوتر قبل الباسورد بس رفض الجلسة بعدها. السجل فيه كل خطوة — ابعتهولي.",
            last
        )
    }

    private fun pickScheme() {
        val order = if (host.substringAfter(':', "").toIntOrNull() != null) listOf("http", "https") else listOf("https", "http")
        for (scheme in order) {
            val candidate = "$scheme://$host"
            try {
                val req = Request.Builder().url("$candidate/").header("User-Agent", UA).get().build()
                http.newCall(req).execute().use { r ->
                    Diag.add("فحص $candidate -> ${r.code} · تحويل: ${r.header("Location") ?: "مفيش"}")
                    if (r.code in 200..499) {
                        base = candidate
                        Diag.add("✔ البروتوكول اللي هستخدمه: $candidate")
                        return
                    }
                }
            } catch (e: Exception) {
                Diag.add("فحص $candidate فشل: ${e.javaClass.simpleName}: ${e.message}")
            }
        }
        throw RouterError(ErrKind.UNREACHABLE, "الراوتر مش بيرد على $host.")
    }

    private fun loginLua() {
        jar.clear()
        loginCount++
        Diag.add("— دخول حديث (LUA) محاولة $loginCount")
        val entry = get("/?_type=loginData&_tag=login_entry")
        val sess = Zte.sessToken(entry)
            ?: throw RouterError(ErrKind.UNSUPPORTED, "الراوتر مش بيستخدم صفحة ZTE الحديثة")
        Diag.add("   sess_token من الراوتر: ${clip(sess, 12)}")
        val lock = Zte.lockingTime(entry)
        if (lock > 0) {
            throw RouterError(ErrKind.AUTH, "الراوتر قافل الدخول $lock ثانية بعد محاولات غلط. استنى وجرّب.")
        }
        val salt = Zte.loginToken(get("/?_type=loginData&_tag=login_token"))
            ?: throw RouterError(ErrKind.UNSUPPORTED, "مفيش رمز دخول في رد الراوتر")
        Diag.add("   salt الدخول: ${clip(salt, 12)}")
        val hashed = Zte.sha256(pass + salt)
        val resp = post(
            "/?_type=loginData&_tag=login_entry",
            listOf("action" to "login", "Username" to user, "Password" to hashed, "_sessionTOKEN" to sess)
        )
        val err = Zte.loginError(resp)
        if (err != null) throw RouterError(ErrKind.AUTH, "اسم المستخدم أو الباسورد غلط ($err)")
        if (!Zte.needRefresh(resp) && Zte.sessToken(resp) == null) {
            throw RouterError(ErrKind.AUTH, "الراوتر رفض الدخول. اتأكد من الباسورد.")
        }
        Zte.sessToken(resp)?.let { sessionToken = it }
        Diag.add("   بعد الدخول: طول رمز الجلسة ${sessionToken.length} · refresh=${Zte.needRefresh(resp)}")
        val home = try { get("/") } catch (e: Exception) { "" }
        Zte.tmpToken(home)?.let { tmpToken = it }
        Diag.add("   رمز الصفحة: " + if (tmpToken.isEmpty()) "مفيش" else "${tmpToken.length} حرف")
    }

    private fun loginLegacy() {
        jar.clear()
        loginCount++
        Diag.add("— دخول قديم (LEGACY) محاولة $loginCount")
        val home = get("/")
        val tok = Zte.legacyToken(home)
            ?: throw RouterError(ErrKind.UNSUPPORTED, "مفيش رمز في صفحة الدخول")
        val salt = Zte.loginToken(get("function_module/login_module/login_page/logintoken_lua.lua"))
            ?: throw RouterError(ErrKind.UNSUPPORTED, "مفيش salt للدخول")
        val hashed = Zte.sha256(pass + salt)
        val resp = post(
            "/",
            listOf("Username" to user, "Password" to hashed, "action" to "login", "_sessionTOKEN" to tok)
        )
        if (resp.contains("loginWrapper") || resp.contains("Welcome, Please login in")) {
            val msg = Regex("var login_err_msg = [\"'](.*?)[\"']").find(resp)?.groupValues?.get(1)
            throw RouterError(ErrKind.AUTH, "الدخول اترفض" + if (!msg.isNullOrBlank()) " ($msg)" else "")
        }
        Zte.tmpToken(resp)?.let { tmpToken = it }
        sessionToken = tok
        Diag.add("   بعد الدخول: طول رمز الجلسة ${sessionToken.length} · رمز الصفحة ${tmpToken.length} حرف")
    }

    // ---------------------------------------------------------------- session

    private fun probeOrder(): List<Tok> = (listOf(tokMode) + Tok.values().toList()).distinct()

    /** Proves the session right after login, and finds which way the router wants the token back. */
    private fun probeRead() {
        val tag = "accessdev_ssiddev_lua.lua"
        val path = if (mode == Mode.LUA) "/?_type=menuData&_tag=$tag" else "/common_page/$tag"
        for (t in probeOrder()) {
            val r = try {
                send("GET", path, null, emptyList(), "/", t)
            } catch (e: RouterError) {
                if (e.kind == ErrKind.SESSION) throw e
                Diag.add("   التحقق بنمط $t ما كملش: ${e.message}")
                continue
            }
            if (!Zte.isLoginPage(r.body)) {
                if (t != tokMode) {
                    tokMode = t
                    Diag.add("✔ الرمز بينفع بنمط $t — هبعت كل الطلبات كده")
                }
                return
            }
            Diag.add("✖ التحقق بنمط $t رجّع صفحة دخول (${r.body.length} حرف)")
        }
        throw RouterError(ErrKind.SESSION, "الراوتر مش قابل الجلسة بأي طريقة إرسال للرمز")
    }

    private fun <T> session(block: () -> T): T {
        return try {
            block()
        } catch (e: RouterError) {
            if (e.kind != ErrKind.SESSION || reauthing) throw e
            reauthing = true
            try {
                Diag.add("… الجلسة انتهت. بدخل تاني وأعيد نفس الطلب مرة واحدة.")
                relogin()
                block()
            } finally {
                reauthing = false
            }
        }
    }

    private fun relogin() {
        val started = mode
        jar.clear()
        sessionToken = ""
        tmpToken = ""
        tokMode = Tok.QUERY
        try {
            if (started == Mode.LUA) loginLua() else loginLegacy()
            probeRead()
            Diag.add("✔ دخلت تاني على $started")
            return
        } catch (e: RouterError) {
            if (e.kind == ErrKind.AUTH) throw e
            Diag.add("✖ الدخول التاني على $started فشل: ${e.message}")
        }
        val other = if (started == Mode.LUA) Mode.LEGACY else Mode.LUA
        mode = other
        jar.clear()
        sessionToken = ""
        tmpToken = ""
        try {
            if (other == Mode.LUA) loginLua() else loginLegacy()
            probeRead()
            Diag.add("✔ دخلت تاني على $other")
        } catch (e: RouterError) {
            if (e.kind == ErrKind.AUTH) throw e
            Diag.add("✖ الدخول التاني على $other فشل: ${e.message}")
            throw RouterError(
                ErrKind.SESSION,
                "الجلسة انتهت والراوتر مش راضي يفتح جلسة جديدة. السجل فيه كل خطوة — ابعتهولي.",
                e
            )
        }
    }

    // ---------------------------------------------------------------- read/write

    private fun openView(view: String) {
        if (mode != Mode.LUA) return
        val r = send("GET", "/?_type=menuView&_tag=$view&Menu3Location=0", null, emptyList(), "/", tokMode)
        if (r.code !in 200..299) Diag.add("⚠ menuView $view رد ${r.code}")
        if (Zte.isLoginPage(r.body) && !r.body.contains("menuView", true)) {
            throw RouterError(ErrKind.SESSION, "الجلسة انتهت")
        }
    }

    private fun readTag(tag: String): String {
        val path = if (mode == Mode.LUA) "/?_type=menuData&_tag=$tag" else "/common_page/$tag"
        for (t in probeOrder()) {
            val r = send("GET", path, null, emptyList(), "/", t)
            if (!Zte.isLoginPage(r.body)) {
                if (t != tokMode) {
                    tokMode = t
                    Diag.add("✔ الرمز بينفع بنمط $t")
                }
                if (r.code !in 200..299) Diag.add("⚠ $tag رد ${r.code}")
                return r.body
            }
            Diag.add("✖ $tag بنمط $t رجّع صفحة دخول (${r.body.length} حرف)")
        }
        throw RouterError(ErrKind.SESSION, "الجلسة انتهت")
    }

    private fun tolerant(block: () -> String): String = try {
        block()
    } catch (e: RouterError) {
        if (e.kind == ErrKind.SESSION) throw e
        ""
    } catch (e: Exception) {
        ""
    }

    private fun readFirst(view: String, vararg tags: String): String {
        tolerant { openView(view); "" }
        for (t in tags) {
            val body = tolerant { readTag(t) }
            if (body.contains("<Instance>")) return body
        }
        if (mode == Mode.LEGACY) {
            tolerant { get("getpage.lua?pid=1002&nextpage=$view.lp") }
            for (t in tags) {
                val body = tolerant { readTag(t) }
                if (body.contains("<Instance>")) return body
            }
        }
        return ""
    }

    private fun mutate(view: String, tag: String, fields: MutableList<Pair<String, String>>) {
        tolerant { openView(view); "" }
        fields.add("_sessionTOKEN" to token())
        val path = if (mode == Mode.LUA) "/?_type=menuData&_tag=$tag" else "/common_page/$tag"
        val body = fields.joinToString("&") { enc(it.first) + "=" + enc(it.second) }
        val resp = postRaw(path, body, check = true)
        if (Zte.isLoginPage(resp)) throw RouterError(ErrKind.SESSION, "الجلسة انتهت")
        val err = Zte.errorOf(resp)
        if (err != null) throw RouterError(ErrKind.REFUSED, "الراوتر رفض التغيير: $err")
    }

    // ---------------------------------------------------------------- devices

    fun devices(): List<Zte.Device> = session {
        val blocked = blockedMacs()
        val out = LinkedHashMap<String, Zte.Device>()

        fun take(xml: String, iface: String) {
            val rows = Zte.instances(xml)
            if (rows.isEmpty()) {
                Diag.add("قايمة $iface فاضية أو مش XML: " + clip(xml, 240))
            }
            for (row in rows) {
                val mac = Zte.normMac(row["MACAddress"] ?: row["MacAddr"] ?: row["MAC"] ?: "")
                if (mac.isEmpty()) continue
                val name = (row["HostName"] ?: row["DeviceName"] ?: "").trim()
                val ip = (row["IPAddress"] ?: row["IpAddr"] ?: "").trim()
                val flag = (row["Active"] ?: row["Online"] ?: row["Status"] ?: "1").trim()
                val online = flag == "1" || flag.equals("true", true) || flag.equals("Up", true)
                val bytes = listOf("RxBytes", "TxBytes", "BytesReceived", "BytesSent", "TotalBytes", "CurrRxSpeed", "Traffic")
                    .mapNotNull { row[it]?.toLongOrNull() }.sum()
                out[mac] = Zte.Device(mac, ip, name, iface, online, blocked.contains(mac), bytes)
            }
        }

        take(readFirst("localNetStatus", "accessdev_ssiddev_lua.lua"), "واي فاي")
        take(readFirst("localNetStatus", "accessdev_landev_lua.lua", "accessdev_landevs_lua.lua"), "سلك")

        if (out.isEmpty()) {
            Diag.add("مفيش أجهزة بالأسماء المعروفة — بجرب أسماء تانية لنفس العيلة")
            val others = listOf(
                "accessdev_landevs_lua.lua", "accessdev_lua.lua", "lan_dev_lua.lua",
                "eth_dev_lua.lua", "hosts_lua.lua", "accessdev_list_lua.lua", "wlan_client_lua.lua"
            )
            for (tag in others) {
                val xml = tolerant { readTag(tag) }
                if (xml.contains("<Instance>")) take(xml, "بديل:$tag")
                if (out.isNotEmpty()) break
            }
        }

        for (mac in blocked) {
            if (!out.containsKey(mac)) out[mac] = Zte.Device(mac, "", "", "محظور", false, true)
        }
        Diag.add("الأجهزة: ${out.size} (محظور ${out.values.count { it.blocked }} · متصل ${out.values.count { it.online }})")
        out.values.sortedWith(
            compareByDescending<Zte.Device> { it.blocked }
                .thenByDescending { it.online }
                .thenBy { it.name.lowercase() }
        )
    }

    private fun probeBlockStyle(): Int {
        val wlan = tolerant { readFirst("netFilter", "wlan_macfilter_lua.lua") }
        if (wlan.contains("MACAddress") || wlan.contains("SrcMacAddr")) return 1
        val fw = tolerant { readFirst("filterCriteria", "firewall_macfilter_m.lua") }
        if (fw.contains("MACAddress") || fw.contains("SrcMacAddr")) return 2
        return 1
    }

    fun blockedMacs(): Set<String> = session {
        if (blockStyle == 0) blockStyle = probeBlockStyle()
        val tag = if (blockStyle == 2) "firewall_macfilter_m.lua" else "wlan_macfilter_lua.lua"
        val view = if (blockStyle == 2) "filterCriteria" else "netFilter"
        val xml = tolerant { readFirst(view, tag) }
        val set = LinkedHashSet<String>()
        for (row in Zte.instances(xml)) {
            val mac = Zte.normMac(row["MACAddress"] ?: row["SrcMacAddr"] ?: "")
            if (mac.isNotEmpty() && mac != "00:00:00:00:00:00") set.add(mac)
        }
        Diag.add("قايمة الحظر: ${set.size} جهاز (ستايل $blockStyle)")
        set
    }

    fun setBlocked(mac: String, blocked: Boolean, name: String) = session {
        val m = Zte.normMac(mac)
        if (m.isEmpty()) throw RouterError(ErrKind.OTHER, "عنوان MAC غلط")
        if (blockStyle == 0) blockStyle = probeBlockStyle()
        val order = if (blockStyle == 2) listOf(2, 1) else listOf(1, 2)
        var last: Exception? = null
        for (style in order) {
            try {
                if (style == 1) blockWlan(m, blocked, name) else blockFirewall(m, blocked, name)
                blockStyle = style
                Diag.add("الحظر اتنفذ بستايل $style · $m · ${if (blocked) "قفل" else "فتح"}")
                return@session
            } catch (e: Exception) {
                last = e
                Diag.add("الحظر بستايل $style فشل: ${e.message}")
                if (e is RouterError && e.kind == ErrKind.SESSION) throw e
            }
        }
        throw (last as? RouterError) ?: RouterError(ErrKind.REFUSED, "الراوتر رفض تعديل قائمة الحظر", last)
    }

    private fun blockWlan(mac: String, blocked: Boolean, name: String) {
        val rows = Zte.instances(readFirst("netFilter", "wlan_macfilter_lua.lua"))
        if (blocked) {
            if (rows.any { Zte.normMac(it["MACAddress"] ?: it["SrcMacAddr"] ?: "") == mac }) return
            mutate(
                "netFilter", "wlan_macfilter_lua.lua",
                mutableListOf(
                    "IF_ACTION" to "Apply",
                    "_InstID" to "-1",
                    "Enable" to "1",
                    "Mode" to "1",
                    "MACAddress" to mac,
                    "Name" to label(name)
                )
            )
        } else {
            val row = rows.firstOrNull { Zte.normMac(it["MACAddress"] ?: it["SrcMacAddr"] ?: "") == mac } ?: return
            val id = row["_InstID"] ?: return
            mutate(
                "netFilter", "wlan_macfilter_lua.lua",
                mutableListOf("IF_ACTION" to "Delete", "_InstID" to id)
            )
        }
    }

    private fun blockFirewall(mac: String, blocked: Boolean, name: String) {
        val baseXml = readFirst("filterCriteria", "firewall_filterglobal_m.lua")
        val flat = Zte.flat(baseXml)
        val mode = flat["MacFilterTarget"] ?: ""
        if (mode.equals("Allow", true)) {
            throw RouterError(
                ErrKind.REFUSED,
                "فلتر الراوتر على وضع القائمة البيضاء. لو قفلته هيفصل كل الأجهزة، فمش هغيّره من هنا."
            )
        }
        val rules = Zte.instances(readFirst("filterCriteria", "firewall_macfilter_m.lua"))
        if (blocked) {
            if (rules.none { Zte.normMac(it["SrcMacAddr"] ?: it["MACAddress"] ?: "") == mac }) {
                mutate(
                    "filterCriteria", "firewall_macfilter_m.lua",
                    mutableListOf(
                        "IF_ACTION" to "Apply",
                        "OBJ_MACFILTER_ID._OBJ_InstID" to "-1",
                        "OBJ_MACFILTER_ID.Name" to label(name),
                        "OBJ_MACFILTER_ID.Type" to "Route",
                        "OBJ_MACFILTER_ID.Protocol" to "ALL",
                        "OBJ_MACFILTER_ID.SrcMacAddr" to mac
                    )
                )
            }
            if (flat["MacFilterEnable"] != "1") {
                mutate(
                    "filterCriteria", "firewall_filterglobal_m.lua",
                    mutableListOf(
                        "IF_ACTION" to "Apply",
                        "OBJ_FWBASE_ID._OBJ_InstID" to (flat["_InstID"] ?: "IGD"),
                        "OBJ_FWBASE_ID.MacFilterEnable" to "1",
                        "OBJ_FWBASE_ID.MacFilterTarget" to "Discard"
                    )
                )
            }
        } else {
            val row = rules.firstOrNull { Zte.normMac(it["SrcMacAddr"] ?: it["MACAddress"] ?: "") == mac } ?: return
            val id = row["_InstID"] ?: return
            mutate(
                "filterCriteria", "firewall_macfilter_m.lua",
                mutableListOf("IF_ACTION" to "Delete", "OBJ_MACFILTER_ID._OBJ_InstID" to id)
            )
        }
    }

    private fun label(name: String): String {
        val clean = name.filter { it.isLetterOrDigit() || it == '-' }.take(12)
        return clean.ifBlank { "Blocked" }
    }

    // ---------------------------------------------------------------- line / speed

    fun lineStatus(): Zte.Line = session {
        val dslXml = readFirst("dslStatus", "dsl_interface_status_lua.lua", "dsl_interface_lua.lua")
        if (!dslXml.contains("<Instance>")) Diag.add("صفحة خط DSL فاضية: " + clip(dslXml, 200))
        val row = Zte.instances(dslXml).firstOrNull() ?: emptyMap()
        val down = row["Downstream_current_rate"]?.toLongOrNull() ?: 0L
        val up = row["Upstream_current_rate"]?.toLongOrNull() ?: 0L
        val snr = (row["Downstream_noise_margin"]?.toDoubleOrNull() ?: 0.0) / 10.0

        var wanConnected = false
        var uptime = 0L
        val wanXml = readFirst(
            "dslWanStatus", "wan_internet_lua.lua&TypeUplink=1&pageType=1",
            "wan_internet_lua.lua&TypeUplink=2&pageType=1"
        )
        for (w in Zte.instances(wanXml)) {
            if ((w["ConnStatus"] ?: "").equals("Connected", true)) {
                wanConnected = true
                uptime = w["UpTime"]?.toLongOrNull() ?: 0L
                break
            }
        }

        val wlanXml = readFirst("localNetStatus", "wlan_status_lua.lua")
        val names = LinkedHashMap<String, String>()
        for (a in Zte.instances(wlanXml)) {
            val alias = a["Alias"] ?: continue
            if (a.containsKey("ESSID")) names[alias] = a["ESSID"] ?: ""
        }
        val ssids = Zte.instances(wlanXml).mapNotNull { c ->
            val view = c["WLANViewName"] ?: return@mapNotNull null
            if (!c.containsKey("TotalBytesSent") && !c.containsKey("TotalBytesReceived")) return@mapNotNull null
            val num = view.filter { it.isDigit() }
            Zte.Ssid(
                names["SSID$num"] ?: "SSID$num",
                c["TotalBytesSent"]?.toLongOrNull() ?: 0L,
                c["TotalBytesReceived"]?.toLongOrNull() ?: 0L
            )
        }
        Diag.add("الخط: نزول $down · طلوع $up · DSL ${row["Status"] ?: "؟"} · نت=${if (wanConnected) "متوصل" else "مش متوصل"}")
        Zte.Line(down, up, snr, row["Status"] ?: "", wanConnected, uptime, ssids, false)
    }

    // ---------------------------------------------------------------- wifi

    fun bands(): List<Zte.Band> = session {
        val xml = readFirst("wlanBasic", "wlan_wlanbasicadconf_lua.lua")
        if (!xml.contains("<Instance>")) Diag.add("إعدادات الواي فاي فاضية: " + clip(xml, 240))
        Zte.instances(xml).mapNotNull { row ->
            val id = row["_InstID"] ?: return@mapNotNull null
            Zte.Band(
                id = id,
                ssid = row["ESSID"] ?: "",
                hidden = row["ESSIDHideEnable"] == "1",
                enabled = row["Enable"] != "0"
            )
        }
    }

    fun setWifi(bandId: String, ssid: String?, newPass: String?, hidden: Boolean?) = session {
        if (ssid != null || hidden != null) {
            val rows = Zte.instances(readFirst("wlanBasic", "wlan_wlanbasicadconf_lua.lua"))
            val row = rows.firstOrNull { it["_InstID"] == bandId }
                ?: throw RouterError(ErrKind.OTHER, "مش لاقي إعدادات الشبكة دي")
            val fields = mutableListOf<Pair<String, String>>()
            for ((k, v) in row) {
                if (k == "_InstID") continue
                val nv = when (k) {
                    "ESSID" -> ssid ?: v
                    "ESSIDHideEnable" -> if (hidden != null) (if (hidden) "1" else "0") else v
                    else -> v
                }
                fields.add(k to nv)
            }
            fields.add("IF_ACTION" to "Apply")
            fields.add("_InstID" to bandId)
            mutate("wlanBasic", "wlan_wlanbasicadconf_lua.lua", fields)
            Diag.add("اسم الشبكة اتحفظ: ${ssid ?: "(زي ما هو)"} · مخفي=${hidden ?: "زي ما هو"}")
        }
        if (newPass != null) {
            val rows = Zte.instances(readFirst("wlanBasic", "wlan_wlanpsk_lua.lua"))
            val row = rows.firstOrNull { (it["_InstID"] ?: "").startsWith(bandId) }
                ?: throw RouterError(ErrKind.OTHER, "مش لاقي إعداد باسورد الواي فاي")
            val fields = mutableListOf<Pair<String, String>>()
            for ((k, v) in row) {
                if (k == "_InstID") continue
                val nv = if (k == "KeyPassphrase" || k == "WPAKey" || k == "PreSharedKey" || k == "Key") newPass else v
                fields.add(k to nv)
            }
            fields.add("IF_ACTION" to "Apply")
            fields.add("_InstID" to row["_InstID"]!!)
            mutate("wlanBasic", "wlan_wlanpsk_lua.lua", fields)
            Diag.add("باسورد الواي فاي اتحفظ (${newPass.length} حرف)")
        }
    }

    fun reboot() {
        runCatching {
            session {
                mutate(
                    "rebootAndReset", "devmgr_restartmgr_lua.lua",
                    mutableListOf("IF_ACTION" to "Restart", "Btn_restart" to "")
                )
            }
        }
    }

    fun logout() {
        runCatching {
            if (mode == Mode.LUA) {
                post("/?_type=loginData&_tag=logout_entry", listOf("IF_LogOff" to "1", "_sessionTOKEN" to token()))
            } else {
                post("/", listOf("IF_LogOff" to "1", "_sessionTOKEN" to token()))
            }
        }
    }
}
