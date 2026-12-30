package com.router.control

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.widget.Toast
import androidx.core.content.FileProvider

/** One tap to get the log off the phone: as a text message, or as a file. */
object LogShare {

    fun share(ctx: Context) {
        val text = Diag.text().ifBlank { ctx.getString(R.string.log_empty) }
        val send = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_SUBJECT, "سجل الراوتر")
            putExtra(Intent.EXTRA_TEXT, ctx.getString(R.string.log_help) + "\n\n" + text)
        }
        runCatching {
            val f = Diag.export(ctx, AppInfo.VERSION)
            val uri = FileProvider.getUriForFile(ctx, ctx.packageName + ".fileprovider", f)
            send.putExtra(Intent.EXTRA_STREAM, uri)
            send.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        runCatching { ctx.startActivity(Intent.createChooser(send, ctx.getString(R.string.share_via))) }
    }

    fun copy(ctx: Context) {
        runCatching {
            val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            val text = Diag.text().ifBlank { ctx.getString(R.string.log_empty) }
            cm.setPrimaryClip(ClipData.newPlainText("router log", text))
            Toast.makeText(ctx, R.string.copied, Toast.LENGTH_SHORT).show()
        }
    }
}
