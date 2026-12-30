package com.router.control

import java.security.MessageDigest

object Zte {

    data class Device(
        val mac: String,
        val ip: String,
        val name: String,
        val iface: String,
        val online: Boolean,
        val blocked: Boolean,
        val bytes: Long = 0L
    )

    data class Band(val id: String, val ssid: String, val hidden: Boolean, val enabled: Boolean)

    data class Ssid(val name: String, val tx: Long, val rx: Long)

    data class Line(
        val downKbps: Long = 0,
        val upKbps: Long = 0,
        val snrDown: Double = 0.0,
        val dslStatus: String = "",
        val wanConnected: Boolean = false,
        val wanUptimeSec: Long = 0,
        val ssids: List<Ssid> = emptyList(),
        val perDeviceTraffic: Boolean = false
    )

    private val INST = Regex("<Instance>(.*?)</Instance>", RegexOption.DOT_MATCHES_ALL)
    private val PAIR = Regex("<ParaName>(.*?)</ParaName>\\s*<ParaValue>(.*?)</ParaValue>", RegexOption.DOT_MATCHES_ALL)
    private val SESS_JSON = Regex("\"sess_token\"\\s*:\\s*\"([^\"]+)\"")
    private val LOGIN_ERR_JSON = Regex("\"loginErrMsg\"\\s*:\\s*\"([^\"]*)\"")
    private val NEED_REFRESH = Regex("\"login_need_refresh\"\\s*:\\s*(true|1)")
    private val LOCK_TIME = Regex("\"lockingTime\"\\s*:\\s*\"?(\\d+)")
    private val LOGIN_TOKEN = Regex("<ajax_response_xml_root>\\s*([^<]+?)\\s*</ajax_response_xml_root>")
    private val TMP = Regex("_sessionTmpToken\\s*=\\s*\"([^\"]+)\"")
    private val ERR_STR = Regex("<IF_ERRORSTR>([^<]*)</IF_ERRORSTR>")
    private val ERR_ID = Regex("<IF_ERRORID>([^<]*)</IF_ERRORID>")
    private val LEGACY_TOK = Regex("_sessionTOKEN[\"']?\\s*,\\s*[\"']?(\\d+)")

    fun sha256(s: String): String {
        val d = MessageDigest.getInstance("SHA-256").digest(s.toByteArray(Charsets.UTF_8))
        val sb = StringBuilder(d.size * 2)
        for (b in d) sb.append(String.format("%02x", b))
        return sb.toString()
    }

    fun unescape(s: String): String = s
        .replace("&lt;", "<").replace("&gt;", ">")
        .replace("&quot;", "\"").replace("&#39;", "'").replace("&apos;", "'")
        .replace("&amp;", "&")

    fun instances(xml: String): List<Map<String, String>> =
        INST.findAll(xml).map { m ->
            val row = LinkedHashMap<String, String>()
            for (p in PAIR.findAll(m.groupValues[1])) {
                var k = p.groupValues[1].trim()
                if (k.startsWith("OBJ_") && k.contains('.')) k = k.substringAfter('.')
                row[k] = unescape(p.groupValues[2].trim())
            }
            row
        }.filter { it.isNotEmpty() }.toList()

    fun flat(xml: String): Map<String, String> {
        val row = LinkedHashMap<String, String>()
        for (p in PAIR.findAll(xml)) {
            var k = p.groupValues[1].trim()
            if (k.startsWith("OBJ_") && k.contains('.')) k = k.substringAfter('.')
            row[k] = unescape(p.groupValues[2].trim())
        }
        return row
    }

    /** null means the router accepted the change; otherwise the router's error text. */
    fun errorOf(xml: String): String? {
        val s = ERR_STR.find(xml)?.groupValues?.get(1)?.trim().orEmpty()
        val id = ERR_ID.find(xml)?.groupValues?.get(1)?.trim().orEmpty()
        val ok = setOf("SUCC", "SUCCESS", "OK", "0", "")
        if (s.uppercase() in ok && (id.isEmpty() || id == "0")) return null
        return s.ifBlank { "خطأ $id" }
    }

    /**
     * A reply that is the router's login page means the session it was given is gone.
     * menuData answers are XML, so any HTML with a login form there is a kicked-out session.
     */
    fun isLoginPage(body: String): Boolean {
        if (body.isEmpty()) return false
        if (body.contains("SessionTimeout", true)) return true
        if (body.contains("ajax_session_timeout", true)) return true
        if (body.contains("Welcome, Please login in", true)) return true
        if (body.contains("loginWrapper") && !body.contains("<Instance>")) return true
        if (body.contains("<Instance>")) return false
        val lower = body.lowercase()
        if (lower.contains("<html") && lower.contains("login") && lower.contains("password")) return true
        return false
    }

    fun isTimeout(body: String): Boolean =
        body.contains("SessionTimeout", true) ||
            body.contains("ajax_session_timeout", true) ||
            body.contains("Welcome, Please login in", true) ||
            (body.contains("loginWrapper") && body.length < 60000)

    fun sessToken(json: String): String? = SESS_JSON.find(json)?.groupValues?.get(1)
    fun loginError(json: String): String? =
        LOGIN_ERR_JSON.find(json)?.groupValues?.get(1)?.takeIf { it.isNotBlank() }

    fun needRefresh(json: String): Boolean = NEED_REFRESH.containsMatchIn(json)
    fun lockingTime(json: String): Int = LOCK_TIME.find(json)?.groupValues?.get(1)?.toIntOrNull() ?: 0

    fun loginToken(xml: String): String? =
        LOGIN_TOKEN.find(xml)?.groupValues?.get(1)?.trim()?.takeIf { it.isNotEmpty() }

    fun tmpToken(html: String): String? {
        val raw = TMP.find(html)?.groupValues?.get(1) ?: return null
        return raw.replace(Regex("\\\\x([0-9a-fA-F]{2})")) { m ->
            m.groupValues[1].toInt(16).toChar().toString()
        }.takeIf { it.isNotEmpty() }
    }

    fun legacyToken(html: String): String? =
        TMP.find(html)?.groupValues?.get(1)
            ?: LEGACY_TOK.find(html)?.groupValues?.get(1)
            ?: Regex("Frm_Logintoken[\"']?\\s*,\\s*[\"']?(\\d+)").find(html)?.groupValues?.get(1)

    fun normMac(s: String): String {
        val hex = s.lowercase().filter { it.isDigit() || it in 'a'..'f' }
        if (hex.length != 12) return ""
        return hex.chunked(2).joinToString(":")
    }

    private val VENDORS = mapOf(
        "001a11" to "Google", "3c5a37" to "Samsung", "8c7712" to "Samsung", "e8508b" to "Samsung",
        "f01898" to "Apple", "a4c361" to "Apple", "9c35eb" to "Apple", "d0c5f3" to "Apple",
        "8c53c3" to "Xiaomi", "64cc2e" to "Xiaomi", "f8a45f" to "Xiaomi", "78 11 dc" to "Xiaomi",
        "3c2eff" to "Huawei", "e0247f" to "Huawei", "00e0fc" to "Huawei", "48db50" to "Huawei",
        "a4 5e 60" to "Vivo", "3c 9c 0f" to "Vivo", "74 ac b9" to "Oppo", "c0ee fb" to "Oppo",
        "b0 e2 35" to "Realme", "ac 5f 3e" to "OnePlus", "94 65 2d" to "OnePlus",
        "00 1b 63" to "Intel", "3c 22 fb" to "Intel", "9c b6 d0" to "Intel",
        "b0 be 76" to "TP-Link", "50 c7 bf" to "TP-Link", "24 0a c4" to "Espressif",
        "f0 81 73" to "Amazon", "68 37 e9" to "Amazon", "34 d2 70" to "Amazon",
        "f4 f5 d8" to "Google", "54 60 09" to "Google", "ac 63 be" to "Amazon",
        "d8 31 34" to "LG", "00 1e 75" to "LG", "f8 d0 ac" to "Sony", "00 24 be" to "Sony",
        "b8 ee 65" to "Nokia", "c8 3f 26" to "Microsoft", "7c 1e 52" to "Microsoft",
        "00 0c 29" to "VMware", "00 50 56" to "VMware", "b8 27 eb" to "Raspberry",
        "dc a6 32" to "Raspberry", "18 fe 34" to "Espressif", "84 f3 eb" to "Espressif",
        "60 01 94" to "Espressif", "44 65 0d" to "Amazon", "38 f7 3d" to "Amazon",
        "50 8a 06" to "Tuya", "68 57 2d" to "Tuya", "dc 4f 22" to "Espressif",
        "5c cf 7f" to "Espressif", "a0 20 a6" to "Espressif", "ec fa bc" to "Espressif",
        "00 1d 0f" to "TP-Link", "60 a4 d0" to "Samsung", "bc 20 a4" to "Samsung"
    )

    fun vendorOf(mac: String): String {
        val hex = mac.lowercase().replace(":", "").replace("-", "")
        if (hex.length < 6) return ""
        val pre = hex.substring(0, 6)
        for ((k, v) in VENDORS) {
            if (k.replace(" ", "") == pre) return v
        }
        return ""
    }
}
