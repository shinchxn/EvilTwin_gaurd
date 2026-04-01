package com.example.eviltwinguard

import android.app.Dialog
import android.content.Context
import android.net.wifi.ScanResult
import android.os.Bundle
import android.widget.TextView

class NetworkDetailDialog(context: Context, private val scanResult: ScanResult) : Dialog(context) {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.dialog_network_detail)

        findViewById<TextView>(R.id.tvDetailSSID).text = scanResult.SSID
        findViewById<TextView>(R.id.tvDetailBSSID).text = scanResult.BSSID
        findViewById<TextView>(R.id.tvDetailSecurity).text = scanResult.capabilities
    }
}
