package com.router.control

import android.content.Context
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Everything the app does with the router, kept so a failure can be read instead of guessed at.
 *
 * Two places at once: a ring buffer for the screen, and a file so the evidence survives the app
 * being closed, the screen being recreated, or the session dying before he can tap anything.
 */
object Diag {

    private const val MAX_LINES = 3000
    private const val MAX_FILE = 512 * 1024

    private val lines = ArrayDeque<String>()
    private var file: File? = null
    private val clock = SimpleDateFormat("HH:mm:ss.SSS", Locale.US)
    private val full = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US)

    fun init(ctx: Context) {
        if (file != null) return
        val f = File(ctx.filesDir, "diag.log")
        file = f
        runCatching {
            if (f.exists()) {
                val kept = f.readLines().takeLast(400)
                synchronized(this) { kept.forEach { lines.addLast(it) } }
            }
        }
    }

    @Synchronized
    fun add(line: String) {
        val row = clock.format(Date()) + "  " + line
        lines.addLast(row)
        while (lines.size > MAX_LINES) lines.removeFirst()
        val f = file ?: return
        runCatching {
            if (f.length() > MAX_FILE) {
                val kept = f.readLines().takeLast(MAX_LINES / 2)
                f.writeText(kept.joinToString("\n") + "\n")
            }
            f.appendText(row + "\n")
        }
    }

    @Synchronized
    fun text(): String = lines.joinToString("\n")

    @Synchronized
    fun clear() {
        lines.clear()
        file?.let { f -> runCatching { f.delete() } }
    }

    /** Writes the whole log to a shareable file and returns it. */
    @Synchronized
    fun export(ctx: Context, version: String): File {
        val dir = File(ctx.cacheDir, "logs")
        runCatching { dir.mkdirs() }
        val out = File(dir, "router-log.txt")
        val body = buildString {
            append("سجل الراوتر\n")
            append("وقت التصدير: ").append(full.format(Date())).append('\n')
            append("إصدار البرنامج: ").append(version).append('\n')
            append("أندرويد: ").append(android.os.Build.VERSION.RELEASE)
            append(" · ").append(android.os.Build.MANUFACTURER).append(' ').append(android.os.Build.MODEL).append('\n')
            append("────────\n")
            append(text())
            append('\n')
        }
        runCatching { out.writeText(body) }
        return out
    }
}

object AppInfo {
    const val VERSION = "1.1 (2)"
}
