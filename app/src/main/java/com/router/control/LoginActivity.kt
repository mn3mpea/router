package com.router.control

import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.View
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.ProgressBar
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import java.util.concurrent.Executors

class LoginActivity : AppCompatActivity() {

    private val ui = Handler(Looper.getMainLooper())
    private val io = Executors.newSingleThreadExecutor()
    private lateinit var prefs: Prefs

    private lateinit var host: EditText
    private lateinit var user: EditText
    private lateinit var pass: EditText
    private lateinit var remember: CheckBox
    private lateinit var connect: Button
    private lateinit var progress: ProgressBar
    private lateinit var status: TextView
    private lateinit var log: TextView
    private lateinit var logToggle: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.decorView.layoutDirection = View.LAYOUT_DIRECTION_RTL
        setContentView(R.layout.activity_login)
        prefs = Prefs(this)
        Diag.init(this)

        host = findViewById(R.id.host)
        user = findViewById(R.id.user)
        pass = findViewById(R.id.pass)
        remember = findViewById(R.id.remember)
        connect = findViewById(R.id.connect)
        progress = findViewById(R.id.progress)
        status = findViewById(R.id.status)
        log = findViewById(R.id.log)
        logToggle = findViewById(R.id.logToggle)

        host.setText(prefs.host)
        user.setText(prefs.user)
        pass.setText(prefs.pass)
        remember.isChecked = prefs.remember

        connect.setOnClickListener { start() }
        findViewById<Button>(R.id.openPage).setOnClickListener {
            val h = host.text.toString().trim().ifBlank { "192.168.1.1" }
            startActivity(Intent(this, RouterWebActivity::class.java).putExtra("host", h))
        }
        logToggle.setOnClickListener {
            if (log.visibility == View.VISIBLE) {
                log.visibility = View.GONE
                logToggle.text = getString(R.string.show_log)
            } else {
                log.text = Diag.text().ifBlank { getString(R.string.log_empty) }
                log.visibility = View.VISIBLE
                logToggle.text = getString(R.string.hide_log)
            }
        }
        findViewById<TextView>(R.id.shareLog).setOnClickListener { LogShare.share(this) }
        findViewById<TextView>(R.id.copyLog).setOnClickListener { LogShare.copy(this) }
        findViewById<TextView>(R.id.clearLog).setOnClickListener {
            Diag.clear()
            log.text = getString(R.string.log_empty)
        }

        if (!Net.onWifi(this)) {
            status.visibility = View.VISIBLE
            status.text = getString(R.string.not_home_wifi)
        }
    }

    private fun start() {
        val h = host.text.toString().trim().ifBlank { "192.168.1.1" }
        val u = user.text.toString().trim().ifBlank { "admin" }
        val p = pass.text.toString()
        if (p.isEmpty()) {
            show("اكتب باسورد الراوتر الأول. مكتوب على اللزقة تحت الراوتر.")
            return
        }
        progress.visibility = View.VISIBLE
        status.visibility = View.GONE
        connect.isEnabled = false

        io.execute {
            try {
                val client = ZteClient(h, u, p)
                client.connect()
                ui.post {
                    Session.client = client
                    Session.host = h
                    prefs.host = h
                    prefs.user = u
                    prefs.remember = remember.isChecked
                    if (remember.isChecked) prefs.pass = p else prefs.forget()
                    progress.visibility = View.GONE
                    connect.isEnabled = true
                    startActivity(Intent(this, DevicesActivity::class.java))
                }
            } catch (e: Throwable) {
                ui.post { fail(e) }
            }
        }
    }

    private fun fail(e: Throwable) {
        progress.visibility = View.GONE
        connect.isEnabled = true
        val msg = when (e) {
            is RouterError -> when (e.kind) {
                ErrKind.UNREACHABLE -> e.message ?: getString(R.string.err_unreachable)
                ErrKind.AUTH -> e.message ?: getString(R.string.err_auth)
                ErrKind.SESSION -> getString(R.string.err_session)
                else -> e.message ?: "حصل خطأ"
            }
            else -> e.message ?: e.javaClass.simpleName
        }
        show(msg)
        log.text = Diag.text().ifBlank { getString(R.string.log_empty) }
        log.visibility = View.VISIBLE
        logToggle.text = getString(R.string.hide_log)
    }

    private fun show(msg: String) {
        status.visibility = View.VISIBLE
        status.text = msg
    }

    override fun onDestroy() {
        io.shutdown()
        super.onDestroy()
    }
}
