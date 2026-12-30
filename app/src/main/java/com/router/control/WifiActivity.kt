package com.router.control

import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.LayoutInflater
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.Switch
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import java.util.concurrent.Executors

class WifiActivity : AppCompatActivity() {

    private val ui = Handler(Looper.getMainLooper())
    private val io = Executors.newSingleThreadExecutor()
    private lateinit var bands: LinearLayout
    private lateinit var progress: ProgressBar
    private lateinit var status: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.decorView.layoutDirection = View.LAYOUT_DIRECTION_RTL
        setContentView(R.layout.activity_wifi)

        bands = findViewById(R.id.bands)
        progress = findViewById(R.id.progress)
        status = findViewById(R.id.status)

        findViewById<TextView>(R.id.adminSteps).text = buildString {
            append("تغيير باسورد الإدارة بيتم من صفحة الراوتر نفسه:\n")
            append("1. اضغط الزرار اللي تحت وافتح الصفحة.\n")
            append("2. ادخل بحساب admin والباسورد الحالي.\n")
            append("3. من القائمة: Management أو Administration ← User Management ← اختار admin وعدّل كلمة السر.\n")
            append("4. احفظ، وبعدها اكتب الباسورد الجديد في شاشة الدخول هنا.\n\n")
            append("المسار بيختلف شوية حسب نسخة الراوتر، بس القسم اسمه Management أو Administration في كل النسخ.")
        }
        findViewById<Button>(R.id.openAdmin).setOnClickListener {
            startActivity(Intent(this, RouterWebActivity::class.java).putExtra("host", Session.host))
        }

        load()
    }

    private fun load() {
        val client = Session.client
        if (client == null) {
            finish()
            return
        }
        progress.visibility = View.VISIBLE
        io.execute {
            try {
                val list = client.bands()
                ui.post {
                    progress.visibility = View.GONE
                    bands.removeAllViews()
                    if (list.isEmpty()) {
                        status.text = "مقدرتش أقرا إعدادات الواي فاي من الراوتر. جرّب من صفحة الراوتر."
                    }
                    for (b in list) addBand(b)
                }
            } catch (e: Throwable) {
                ui.post {
                    progress.visibility = View.GONE
                    status.text = when (e) {
                        is RouterError -> e.message ?: "حصل خطأ"
                        else -> e.message ?: "حصل خطأ"
                    }
                }
            }
        }
    }

    private fun addBand(b: Zte.Band) {
        val card = LayoutInflater.from(this).inflate(R.layout.item_band, bands, false)
        val title = card.findViewById<TextView>(R.id.bandTitle)
        val ssid = card.findViewById<EditText>(R.id.ssid)
        val pass = card.findViewById<EditText>(R.id.wifiPass)
        val hidden = card.findViewById<Switch>(R.id.hidden)
        val save = card.findViewById<Button>(R.id.save)

        title.text = if (b.id.contains("5")) "شبكة 5 جيجا" else if (b.id.contains("1")) "شبكة 2.4 جيجا" else "شبكة ${b.id}"
        ssid.setText(b.ssid)
        hidden.isChecked = b.hidden

        save.setOnClickListener {
            val newSsid = ssid.text.toString().trim()
            val newPass = pass.text.toString()
            if (newSsid.isEmpty()) {
                Toast.makeText(this, "اسم الشبكة مش فاضي", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            if (newPass.isNotEmpty() && newPass.length < 8) {
                Toast.makeText(this, "باسورد الواي فاي لازم 8 حروف على الأقل", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            val client = Session.client ?: return@setOnClickListener
            save.isEnabled = false
            progress.visibility = View.VISIBLE
            io.execute {
                try {
                    client.setWifi(b.id, newSsid, newPass.ifEmpty { null }, hidden.isChecked)
                    ui.post {
                        progress.visibility = View.GONE
                        save.isEnabled = true
                        pass.setText("")
                        Toast.makeText(this, getString(R.string.wifi_saved), Toast.LENGTH_LONG).show()
                    }
                } catch (e: Throwable) {
                    ui.post {
                        progress.visibility = View.GONE
                        save.isEnabled = true
                        val msg = if (e is RouterError) e.message ?: "حصل خطأ" else e.message ?: "حصل خطأ"
                        Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
                    }
                }
            }
        }
        bands.addView(card)
    }

    override fun onDestroy() {
        io.shutdown()
        super.onDestroy()
    }
}
