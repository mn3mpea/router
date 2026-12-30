package com.router.control

import android.content.Context
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.BaseAdapter
import android.widget.TextView

class DeviceAdapter(
    private val ctx: Context,
    private val aliasOf: (String) -> String,
    private val onToggle: (Zte.Device) -> Unit
) : BaseAdapter() {

    private val items = ArrayList<Zte.Device>()

    fun set(devices: List<Zte.Device>) {
        items.clear()
        items.addAll(devices)
        notifyDataSetChanged()
    }

    override fun getCount(): Int = items.size
    override fun getItem(position: Int): Zte.Device = items[position]
    override fun getItemId(position: Int): Long = position.toLong()

    fun title(d: Zte.Device): String {
        val alias = aliasOf(d.mac)
        if (alias.isNotBlank()) return alias
        if (d.name.isNotBlank()) return d.name
        val vendor = Zte.vendorOf(d.mac)
        return if (vendor.isNotBlank()) vendor else "جهاز غير معروف"
    }

    override fun getView(position: Int, convertView: View?, parent: ViewGroup?): View {
        val view = convertView ?: LayoutInflater.from(ctx).inflate(R.layout.item_device, parent, false)
        val d = items[position]

        val name = view.findViewById<TextView>(R.id.name)
        val chip = view.findViewById<TextView>(R.id.chip)
        val sub = view.findViewById<TextView>(R.id.sub)
        val mac = view.findViewById<TextView>(R.id.mac)
        val action = view.findViewById<TextView>(R.id.action)

        name.text = title(d)

        chip.text = when {
            d.blocked -> ctx.getString(R.string.blocked_chip)
            d.online -> ctx.getString(R.string.online_chip)
            else -> ctx.getString(R.string.offline_chip)
        }
        if (d.blocked || !d.online) {
            chip.setBackgroundResource(R.drawable.chip_off)
            chip.setTextColor(ctx.getColor(R.color.danger))
        } else {
            chip.setBackgroundResource(R.drawable.chip_on)
            chip.setTextColor(ctx.getColor(R.color.accent))
        }

        val bits = ArrayList<String>()
        if (d.ip.isNotBlank()) bits.add(d.ip)
        bits.add(d.iface)
        val vendor = Zte.vendorOf(d.mac)
        if (vendor.isNotBlank()) bits.add(vendor)
        if (d.bytes > 0) bits.add(formatBytes(d.bytes))
        sub.text = bits.joinToString(" · ")

        mac.text = d.mac

        action.text = if (d.blocked) ctx.getString(R.string.unblock) else ctx.getString(R.string.block)
        action.setOnClickListener { onToggle(d) }

        return view
    }

    private fun formatBytes(v: Long): String = when {
        v >= 1024L * 1024 * 1024 -> String.format("%.1f جيجا", v / (1024.0 * 1024 * 1024))
        v >= 1024L * 1024 -> String.format("%.1f ميجا", v / (1024.0 * 1024))
        v >= 1024L -> String.format("%.0f كيلو", v / 1024.0)
        else -> "$v بايت"
    }
}
