package com.cvehunter.scan

import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.*
import com.cvehunter.model.*

class BluetoothScanner(private val ctx: Context) {

    private var receiver: BroadcastReceiver? = null
    private var bleCallback: ScanCallback? = null

    @SuppressLint("MissingPermission")
    fun start(onDevice: (DiscoveredDevice) -> Unit): Boolean {
        val adapter = BluetoothAdapter.getDefaultAdapter() ?: return false
        if (!adapter.isEnabled) return false

        // Classic discovery
        val r = object : BroadcastReceiver() {
            override fun onReceive(c: Context?, i: Intent?) {
                if (i?.action != BluetoothDevice.ACTION_FOUND) return
                @Suppress("DEPRECATION")
                val d: BluetoothDevice = i.getParcelableExtra(BluetoothDevice.EXTRA_DEVICE) ?: return
                val rssi = i.getShortExtra(BluetoothDevice.EXTRA_RSSI, Short.MIN_VALUE).toInt()
                onDevice(toDevice(d, rssi, "classic"))
            }
        }
        receiver = r
        runCatching {
            ctx.applicationContext.registerReceiver(r, IntentFilter(BluetoothDevice.ACTION_FOUND))
            adapter.startDiscovery()
        }

        // BLE scan
        val cb = object : ScanCallback() {
            override fun onScanResult(callbackType: Int, result: ScanResult) {
                onDevice(toDevice(result.device, result.rssi, "ble"))
            }
        }
        bleCallback = cb
        runCatching {
            val settings = ScanSettings.Builder()
                .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY)
                .build()
            adapter.bluetoothLeScanner?.startScan(null, settings, cb)
        }
        return true
    }

    @SuppressLint("MissingPermission")
    fun stop() {
        val adapter = BluetoothAdapter.getDefaultAdapter()
        runCatching { receiver?.let { ctx.applicationContext.unregisterReceiver(it) } }
        receiver = null
        runCatching { adapter?.cancelDiscovery() }
        runCatching { bleCallback?.let { adapter?.bluetoothLeScanner?.stopScan(it) } }
        bleCallback = null
    }

    @SuppressLint("MissingPermission")
    private fun toDevice(d: BluetoothDevice, rssi: Int, mode: String): DiscoveredDevice {
        val name: String? = runCatching { d.name }.getOrNull()
        return DiscoveredDevice(
            id = "bt:${d.address}",
            name = name,
            address = d.address,
            kind = DeviceKind.BLUETOOTH,
            extra = "$mode | RSSI $rssi dBm | ${d.bluetoothClass?.majorDeviceClass ?: 0}"
        )
    }
}
