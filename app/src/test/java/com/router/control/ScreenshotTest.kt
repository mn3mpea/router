package com.router.control

import android.view.LayoutInflater
import android.widget.ListView
import app.cash.paparazzi.DeviceConfig
import app.cash.paparazzi.Paparazzi
import org.junit.Rule
import org.junit.Test

class ScreenshotTest {

    @get:Rule
    val paparazzi = Paparazzi(deviceConfig = DeviceConfig.PIXEL_5, theme = "AppTheme")

    @Test
    fun devicesScreen() {
        val view = LayoutInflater.from(paparazzi.context).inflate(R.layout.activity_devices, null, false)
        val list = view.findViewById<ListView>(R.id.list)
        val adapter = DeviceAdapter(paparazzi.context, { "" }) {}
        adapter.set(
            listOf(
                Zte.Device("aa:bb:cc:dd:ee:01", "192.168.1.5", "Redmi Note 14", "واي فاي", true, false),
                Zte.Device("3c:5a:37:11:22:33", "192.168.1.8", "", "واي فاي", true, false),
                Zte.Device("8c:53:c3:44:55:66", "192.168.1.9", "Smart TV", "واي فاي", true, true),
                Zte.Device("00:1b:63:aa:bb:cc", "192.168.1.12", "Laptop", "سلك", false, false)
            )
        )
        list.adapter = adapter
        paparazzi.snapshot(view)
    }

    @Test
    fun loginScreen() {
        val view = LayoutInflater.from(paparazzi.context).inflate(R.layout.activity_login, null, false)
        paparazzi.snapshot(view)
    }
}
