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

/** Small in-memory log so a failure says what the router actually answered. */
object Diag {
    private val lines = ArrayDeque<String>()

    @Synchronized
    fun add(line: String) {
        lines.addLast(line)
        while (lines.size > 120) lines.removeFirst()
    }

    @Synchronized
    fun text(): String = lines.joinToString("\n")

    @Synchronized
    fun clear() {
        lines.clear()
    }
}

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
        .sslSocketFactory(ctx.socketFactory, tm)
        .hostnameVerifier { _, _ -> true }
        .connectionSpecs(listOf(legacy, ConnectionSpec.CLEARTEXT))
        .build()
}

/**
 * Talks to a ZTE home gateway (ZXHN H188A family) the way its own web page does.
 *
 * Two firmware families exist on these boxes and they log in differently:
 *  - LUA   : /?_type=loginData&_tag=login_entry  -> {"sess_token":..}, then menuView/menuData tags.
 *  - LEGACY: GET / -> _sessionTOKEN, logintoken_lua.lua salt, then common_page/<tag>.
 * The client tries LUA first and falls back to LEGACY only when the router does not understand
 * the LUA handshake. A rejected password is never retried, so the router's lockout is not tripped.
 */
class ZteClient(hostIn: String, private val user: String, private val pass: String) {

    enum class Mode { LUA, LEGACY }

    var mode: Mode = Mode.LUA
        private set

    private var host: String = hostIn.trim()
        .removePrefix("http://").removePrefix("https://")
        .trimEnd('/').substringBefore('/')

    private var base = ""
    private var sessionToken = ""
    private var tmpToken = ""
    private var blockStyle = 0 // 0 unknown, 1 wlan_macfilter, 2 firewall mac filter

    private val jar = object : CookieJar {
        private val store = LinkedHashMap<String, Cookie>()
        override fun saveFromResponse(url: HttpUrl, cookies: List<Cookie>) {
            synchronized(store) { for (c in cookies) store[c.name] = c }
        }

        override fun loadForRequest(url: HttpUrl): List<Cookie> {
            synchronized(store) { return store.values.toList() }
        }

        fun clear() {
            synchronized(store) { store.clear() }
        }
    }

    private val http = buildHttp(jar)

    // ---------------------------------------------------------------- plumbing

    private fun enc(s: String) = URLEncoder.encode(s, "UTF-8")

    private fun get(path: String, referer: String = "/"): String {
        val req = Request.Builder()
            .url(base + path)
            .header("User-Agent", UA)
            .header("Referer", base + referer)
            .header("X-Requested-With", "XMLHttpRequest")
            .header("Accept", "*/*")
            .get()
            .build()
        try {
            http.newCall(req).execute().use { r ->
                val body = r.body?.string().orEmpty()
                Diag.add("GET  $path  -> ${r.code}  ${summarize(body)}")
                if (!r.isSuccessful) throw RouterError(ErrKind.OTHER, "الراوتر رد بـ ${r.code}")
                return body
            }
        } catch (e: RouterError) {
            throw e
        } catch (e: Exception) {
            throw RouterError(ErrKind.UNREACHABLE, "الاتصال بالراوتر اتقطع (${e.message ?: e.javaClass.simpleName})", e)
        }
    }

    private fun postRaw(path: String, body: String, check: Boolean = false, referer: String = "/"): String {
        val b = Request.Builder()
            .url(base + path)
            .header("User-Agent", UA)
            .header("Referer", base + referer)
            .header("X-Requested-With", "XMLHttpRequest")
            .header("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
        if (check) b.header("Check", Zte.sha256(body))
        val req = b.post(body.toRequestBody(FORM)).build()
        try {
            http.newCall(req).execute().use { r ->
                val resp = r.body?.string().orEmpty()
                Diag.add("POST $path  -> ${r.code}  ${summarize(resp)}")
                if (!r.isSuccessful) throw RouterError(ErrKind.OTHER, "الراوتر رد بـ ${r.code} على الحفظ")
                return resp
            }
        } catch (e: RouterError) {
            throw e
        } catch (e: Exception) {
            throw RouterError(ErrKind.UNREACHABLE, "الاتصال بالراوتر اتقطع (${e.message ?: e.javaClass.simpleName})", e)
        }
    }

    private fun post(path: String, fields: List<Pair<String, String>>, check: Boolean = false): String =
        postRaw(path, fields.joinToString("&") { enc(it.first) + "=" + enc(it.second) }, check)

    private fun summarize(body: String): String = when {
        body.isEmpty() -> "رد فاضي"
        Zte.isTimeout(body) -> "الجلسة انتهت"
        body.contains("sess_token") -> "JSON دخول"
        body.contains("<IF_ERRORSTR>") -> "XML: " + (Zte.errorOf(body) ?: "تمام")
        body.contains("<Instance>") -> "XML (${Zte.instances(body).size} عنصر)"
        body.contains("_sessionTmpToken") -> "صفحة + رمز"
        else -> "${body.length} حرف"
    }

    private fun token(): String = if (tmpToken.isNotEmpty()) tmpToken else sessionToken

    // ---------------------------------------------------------------- connect

    fun reachable(): Boolean {
        val name = host.substringBefore(':')
        val explicit = host.substringAfter(':', "").toIntOrNull()
        val ports = if (explicit != null) listOf(explicit) else listOf(443, 80)
        for (port in ports) {
            try {
                Socket().use { it.connect(InetSocketAddress(name, port), 1500) }
                return true
            } catch (_: Exception) {
            }
        }
        return false
    }

    fun connect() {
        Diag.clear()
        if (!reachable()) {
            throw RouterError(ErrKind.UNREACHABLE, "مش لاقي الراوتر على $host. اتأكد إنك متوصل بواي فاي البيت.")
        }
        if (base.isEmpty()) pickScheme()
        try {
            loginLua()
            mode = Mode.LUA
            return
        } catch (e: RouterError) {
            if (e.kind == ErrKind.AUTH) throw e
            Diag.add("الدخول الحديث مرفوض: ${e.message}")
        }
        jar.clear()
        sessionToken = ""
        tmpToken = ""
        try {
            loginLegacy()
            mode = Mode.LEGACY
        } catch (e: RouterError) {
            if (e.kind == ErrKind.AUTH) throw e
            throw RouterError(
                ErrKind.AUTH,
                "الراوتر رد لكن البرنامج مش عارف يدخل. اتأكد من الباسورد، أو افتح صفحة الراوتر وشوف بنفسك.",
                e
            )
        }
    }

    private fun pickScheme() {
        val order = if (host.substringAfter(':', "").toIntOrNull() != null) listOf("http", "https") else listOf("https", "http")
        for (scheme in order) {
            val candidate = "$scheme://$host"
            try {
                val req = Request.Builder().url("$candidate/").header("User-Agent", UA).get().build()
                http.newCall(req).execute().use { r ->
                    val code = r.code
                    Diag.add("فحص $candidate -> $code")
                    if (code in 200..499) {
                        base = candidate
                        return
                    }
                }
            } catch (e: Exception) {
                Diag.add("فحص $candidate فشل: ${e.message ?: e.javaClass.simpleName}")
            }
        }
        throw RouterError(ErrKind.UNREACHABLE, "الراوتر مش بيرد على $host.")
    }

    private fun loginLua() {
        jar.clear()
        val entry = get("/?_type=loginData&_tag=login_entry")
        val sess = Zte.sessToken(entry)
            ?: throw RouterError(ErrKind.UNSUPPORTED, "الراوتر مش بيستخدم صفحة ZTE الحديثة")
        val lock = Zte.lockingTime(entry)
        if (lock > 0) {
            throw RouterError(ErrKind.AUTH, "الراوتر قافل الدخول $lock ثانية بعد محاولات غلط. استنى وجرّب.")
        }
        val salt = Zte.loginToken(get("/?_type=loginData&_tag=login_token"))
            ?: throw RouterError(ErrKind.UNSUPPORTED, "مفيش رمز دخول في رد الراوتر")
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
        val home = try { get("/") } catch (e: Exception) { "" }
        Zte.tmpToken(home)?.let { tmpToken = it }
    }

    private fun loginLegacy() {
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
    }

    // ---------------------------------------------------------------- read/write

    private fun openView(view: String) {
        if (mode == Mode.LUA) {
            val html = get("/?_type=menuView&_tag=$view&Menu3Location=0")
            if (Zte.isTimeout(html) && !html.contains("menuView")) {
                throw RouterError(ErrKind.SESSION, "الجلسة انتهت")
            }
            Zte.tmpToken(html)?.let { tmpToken = it }
        }
    }

    private fun readTag(tag: String): String {
        val path = if (mode == Mode.LUA) "/?_type=menuData&_tag=$tag" else "/common_page/$tag"
        val body = get(path)
        if (Zte.isTimeout(body)) throw RouterError(ErrKind.SESSION, "الجلسة انتهت")
        return body
    }

    /** Runs a read, but an expired session is a real failure and must reach the caller. */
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
        val resp = postRaw(path, fields.joinToString("&") { enc(it.first) + "=" + enc(it.second) }, check = true)
        if (Zte.isTimeout(resp)) throw RouterError(ErrKind.SESSION, "الجلسة انتهت")
        val err = Zte.errorOf(resp)
        if (err != null) throw RouterError(ErrKind.REFUSED, "الراوتر رفض التغيير: $err")
    }

    // ---------------------------------------------------------------- devices

    fun devices(): List<Zte.Device> {
        val blocked = blockedMacs()
        val out = LinkedHashMap<String, Zte.Device>()

        fun take(xml: String, iface: String) {
            for (row in Zte.instances(xml)) {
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

        for (mac in blocked) {
            if (!out.containsKey(mac)) out[mac] = Zte.Device(mac, "", "", "محظور", false, true)
        }
        return out.values.sortedWith(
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

    fun blockedMacs(): Set<String> {
        if (blockStyle == 0) blockStyle = probeBlockStyle()
        val tag = if (blockStyle == 2) "firewall_macfilter_m.lua" else "wlan_macfilter_lua.lua"
        val view = if (blockStyle == 2) "filterCriteria" else "netFilter"
        val xml = tolerant { readFirst(view, tag) }
        val set = LinkedHashSet<String>()
        for (row in Zte.instances(xml)) {
            val mac = Zte.normMac(row["MACAddress"] ?: row["SrcMacAddr"] ?: "")
            if (mac.isNotEmpty() && mac != "00:00:00:00:00:00") set.add(mac)
        }
        return set
    }

    fun setBlocked(mac: String, blocked: Boolean, name: String) {
        val m = Zte.normMac(mac)
        if (m.isEmpty()) throw RouterError(ErrKind.OTHER, "عنوان MAC غلط")
        if (blockStyle == 0) blockStyle = probeBlockStyle()
        val order = if (blockStyle == 2) listOf(2, 1) else listOf(1, 2)
        var last: Exception? = null
        for (style in order) {
            try {
                if (style == 1) blockWlan(m, blocked, name) else blockFirewall(m, blocked, name)
                blockStyle = style
                return
            } catch (e: Exception) {
                last = e
                Diag.add("الحظر بستايل $style فشل: ${e.message}")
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
        val base = Zte.flat(baseXml)
        val mode = base["MacFilterTarget"] ?: ""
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
            if (base["MacFilterEnable"] != "1") {
                mutate(
                    "filterCriteria", "firewall_filterglobal_m.lua",
                    mutableListOf(
                        "IF_ACTION" to "Apply",
                        "OBJ_FWBASE_ID._OBJ_InstID" to (base["_InstID"] ?: "IGD"),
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

    fun lineStatus(): Zte.Line {
        val dslXml = readFirst("dslStatus", "dsl_interface_status_lua.lua", "dsl_interface_lua.lua")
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
        return Zte.Line(down, up, snr, row["Status"] ?: "", wanConnected, uptime, ssids, false)
    }

    // ---------------------------------------------------------------- wifi

    fun bands(): List<Zte.Band> {
        val xml = readFirst("wlanBasic", "wlan_wlanbasicadconf_lua.lua")
        return Zte.instances(xml).mapNotNull { row ->
            val id = row["_InstID"] ?: return@mapNotNull null
            Zte.Band(
                id = id,
                ssid = row["ESSID"] ?: "",
                hidden = row["ESSIDHideEnable"] == "1",
                enabled = row["Enable"] != "0"
            )
        }
    }

    fun setWifi(bandId: String, ssid: String?, newPass: String?, hidden: Boolean?) {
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
        }
    }

    fun reboot() {
        runCatching {
            mutate(
                "rebootAndReset", "devmgr_restartmgr_lua.lua",
                mutableListOf("IF_ACTION" to "Restart", "Btn_restart" to "")
            )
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
