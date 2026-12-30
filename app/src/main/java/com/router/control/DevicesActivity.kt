package com.router.control

import android.app.AlertDialog
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.view.View
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import java.util.concurrent.Executors

class DevicesActivity : AppCompatActivity() {

    private val ui = Handler(Looper.getMainLooper())
    private val io = Executors.newSingleThreadExecutor()
    private lateinit var prefs: Prefs
    private lateinit var adapter: DeviceAdapter
    private lateinit var list: ListView
    private lateinit var progress: ProgressBar
    private lateinit var banner: TextView
    private lateinit var empty: TextView
    private var line: Zte.Line? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.decorView.layoutDirection = View.LAYOUT_DIRECTION_RTL
        setContentView(R.layout.activity_devices)
        prefs = Prefs(this)
        Diag.init(this)

        if (Session.client == null) {
            startActivity(Intent(this, LoginActivity::class.java))
            finish()
            return
        }

        list = findViewById(R.id.list)
        progress = findViewById(R.id.progress)
        banner = findViewById(R.id.banner)
        empty = findViewById(R.id.empty)

        adapter = DeviceAdapter(this, { mac -> prefs.alias(mac) }) { d -> askToggle(d) }
        list.adapter = adapter
        list.setOnItemLongClickListener { _, _, pos, _ ->
            askRename(adapter.getItem(pos))
            true
        }

        findViewById<TextView>(R.id.refresh).setOnClickListener { load() }
        findViewById<TextView>(R.id.logBtn).setOnClickListener { showLog() }
        findViewById<TextView>(R.id.tabWifi).setOnClickListener {
            startActivity(Intent(this, WifiActivity::class.java))
        }
        findViewById<TextView>(R.id.tabPage).setOnClickListener { openPage() }
        findViewById<TextView>(R.id.tabSpeed).setOnClickListener { showSpeed() }
        findViewById<TextView>(R.id.tabLogout).setOnClickListener { logout() }

        load()
    }

    override fun onResume() {
        super.onResume()
        if (line != null) load()
    }

    private fun load() {
        val client = Session.client ?: return
        progress.visibility = View.VISIBLE
        io.execute {
            var err: Throwable? = null
            var devs: List<Zte.Device> = emptyList()
            var l: Zte.Line? = null
            try {
                devs = client.devices()
            } catch (e: Throwable) {
                err = e
            }
            l = try { client.lineStatus() } catch (e: Throwable) { null }
            ui.post {
                progress.visibility = View.GONE
                line = l
                val problem = err
                if (problem != null) {
                    banner.visibility = View.VISIBLE
                    banner.text = describe(problem) + "\n" + getString(R.string.log_tip)
                    if (problem is RouterError && problem.kind == ErrKind.AUTH) {
                        backToLogin(problem.message ?: "")
                    }
                } else {
                    banner.visibility = View.GONE
                    adapter.set(devs)
                    if (devs.isEmpty()) {
                        empty.visibility = View.VISIBLE
                        empty.text = "الراوتر رد على البرنامج، بس رجّع قايمة أجهزة فاضية. غالباً نسخة الراوتر دي بتسمّي صفحة الأجهزة باسم تاني. افتح صفحة الراوتر وشوف الأجهزة بنفسك."
                    } else {
                        empty.visibility = View.GONE
                    }
                    if (!Net.onWifi(this)) {
                        banner.visibility = View.VISIBLE
                        banner.text = getString(R.string.not_home_wifi)
                    }
                }
            }
        }
    }

    private fun showLog() {
        val view = TextView(this).apply {
            text = Diag.text().ifBlank { getString(R.string.log_empty) }
            textSize = 9f
            setTextColor(getColor(R.color.text2))
            typeface = android.graphics.Typeface.MONOSPACE
            setPadding(40, 30, 40, 10)
            setTextIsSelectable(true)
        }
        val scroll = ScrollView(this).apply { addView(view) }
        AlertDialog.Builder(this)
            .setTitle(R.string.log_title)
            .setView(scroll)
            .setPositiveButton(R.string.share_log) { _, _ -> LogShare.share(this) }
            .setNeutralButton(R.string.copy_log) { _, _ -> LogShare.copy(this) }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun describe(e: Throwable): String = when (e) {
        is RouterError -> when (e.kind) {
            ErrKind.UNREACHABLE -> e.message ?: getString(R.string.err_unreachable)
            ErrKind.SESSION -> getString(R.string.err_session)
            ErrKind.AUTH -> e.message ?: getString(R.string.err_auth)
            ErrKind.REFUSED -> e.message ?: "الراوتر رفض الطلب"
            ErrKind.UNSUPPORTED -> e.message ?: "الراوتر ده مش بيدعم الحاجة دي"
            else -> e.message ?: "حصل خطأ"
        }
        else -> e.message ?: e.javaClass.simpleName
    }

    private fun askToggle(d: Zte.Device) {
        if (!d.blocked) {
            AlertDialog.Builder(this)
                .setTitle(R.string.confirm_block)
                .setMessage(getString(R.string.confirm_block_msg) + "\n\n" + d.mac)
                .setPositiveButton(R.string.yes) { _, _ -> toggle(d, true) }
                .setNegativeButton(R.string.no, null)
                .show()
        } else {
            toggle(d, false)
        }
    }

    private fun toggle(d: Zte.Device, block: Boolean) {
        val client = Session.client ?: return
        progress.visibility = View.VISIBLE
        io.execute {
            try {
                client.setBlocked(d.mac, block, adapter.title(d))
                ui.post {
                    progress.visibility = View.GONE
                    Toast.makeText(this, if (block) "اتقفل النت عن الجهاز" else "رجّعنا النت للجهاز", Toast.LENGTH_SHORT).show()
                    load()
                }
            } catch (e: Throwable) {
                ui.post {
                    progress.visibility = View.GONE
                    Toast.makeText(this, describe(e), Toast.LENGTH_LONG).show()
                }
            }
        }
    }

    private fun askRename(d: Zte.Device) {
        val input = EditText(this)
        input.setText(prefs.alias(d.mac))
        input.hint = adapter.title(d)
        input.setSingleLine(true)
        input.inputType = InputType.TYPE_CLASS_TEXT
        val box = LinearLayout(this)
        box.setPadding(48, 24, 48, 0)
        box.addView(input, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT))
        AlertDialog.Builder(this)
            .setTitle(R.string.rename)
            .setMessage(R.string.rename_msg)
            .setView(box)
            .setPositiveButton(R.string.save) { _, _ ->
                prefs.setAlias(d.mac, input.text.toString().trim())
                adapter.notifyDataSetChanged()
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun showSpeed() {
        val l = line
        val text = StringBuilder()
        if (l == null) {
            text.append("مقدرتش أقرا السرعة من الراوتر دلوقتي. جرّب تحديث.")
        } else {
            val down = String.format("%.1f", l.downKbps / 1024.0)
            val up = String.format("%.1f", l.upKbps / 1024.0)
            if (l.downKbps > 0 || l.upKbps > 0) {
                text.append("سرعة الخط: تنزيل $down ميجا / رفع $up ميجا\n")
            } else {
                text.append("الراوتر مش بيعرض سرعة الخط في الصفحة دي.\n")
            }
            if (l.dslStatus.isNotBlank()) text.append("حالة الخط: ${l.dslStatus}")
            if (l.snrDown > 0) text.append(" · SNR ${String.format("%.1f", l.snrDown)} dB")
            text.append("\n")
            text.append(if (l.wanConnected) "الإنترنت: متوصل" else "الإنترنت: مش متوصل")
            if (l.wanUptimeSec > 0) {
                val h = l.wanUptimeSec / 3600
                val m = (l.wanUptimeSec % 3600) / 60
                text.append(" · متوصل من $h س $m د")
            }
            text.append("\n\n")
            if (l.ssids.isNotEmpty()) {
                text.append("حركة كل شبكة (من الراوتر):\n")
                for (s in l.ssids) {
                    text.append("${s.name}: نزل ${gb(s.rx)} / طلع ${gb(s.tx)}\n")
                }
                text.append("\n")
            }
            text.append("استخدام كل جهاز لوحده: الراوتر ده مش بيطلع أرقام لكل جهاز، فالبرنامج مش بيعرض رقم مزيّف.")
        }
        AlertDialog.Builder(this)
            .setTitle("السرعة الفعلية")
            .setMessage(text.toString())
            .setPositiveButton("تمام", null)
            .show()
    }

    private fun gb(v: Long): String = when {
        v >= 1024L * 1024 * 1024 -> String.format("%.2f جيجا", v / (1024.0 * 1024 * 1024))
        v >= 1024L * 1024 -> String.format("%.1f ميجا", v / (1024.0 * 1024))
        else -> String.format("%.0f كيلو", v / 1024.0)
    }

    private fun openPage() {
        startActivity(Intent(this, RouterWebActivity::class.java).putExtra("host", Session.host))
    }

    private fun logout() {
        val client = Session.client
        io.execute { runCatching { client?.logout() } }
        Session.client = null
        startActivity(Intent(this, LoginActivity::class.java))
        finish()
    }

    private fun backToLogin(msg: String) {
        Session.client = null
        Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
        startActivity(Intent(this, LoginActivity::class.java))
        finish()
    }

    override fun onDestroy() {
        io.shutdown()
        super.onDestroy()
    }
}
