package com.router.control

import android.content.Context

class Prefs(ctx: Context) {
    private val p = ctx.getSharedPreferences("router", Context.MODE_PRIVATE)

    var host: String
        get() = p.getString("host", "192.168.1.1") ?: "192.168.1.1"
        set(v) = p.edit().putString("host", v).apply()

    var user: String
        get() = p.getString("user", "admin") ?: "admin"
        set(v) = p.edit().putString("user", v).apply()

    var pass: String
        get() = Secret.decrypt(p.getString("pass", "") ?: "")
        set(v) = p.edit().putString("pass", Secret.encrypt(v)).apply()

    var remember: Boolean
        get() = p.getBoolean("remember", true)
        set(v) = p.edit().putBoolean("remember", v).apply()

    fun alias(mac: String): String {
        val raw = p.getString("aliases", "") ?: ""
        for (line in raw.split("\n")) {
            val i = line.indexOf('\t')
            if (i > 0 && line.substring(0, i) == mac) return line.substring(i + 1)
        }
        return ""
    }

    fun setAlias(mac: String, name: String) {
        val raw = p.getString("aliases", "") ?: ""
        val kept = raw.split("\n").filter { it.isNotBlank() && !it.startsWith("$mac\t") }
        val next = (kept + "$mac\t$name").joinToString("\n")
        p.edit().putString("aliases", next).apply()
    }

    fun forget() {
        p.edit().remove("pass").apply()
    }
}
