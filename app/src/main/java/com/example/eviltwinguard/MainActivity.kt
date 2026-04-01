package com.example.eviltwinguard

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.wifi.ScanResult
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.*
import android.provider.Settings
import android.widget.Button
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.ActivityCompat
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView

class MainActivity : AppCompatActivity() {

    private lateinit var wifiManager: WifiManager
    private lateinit var recyclerView: RecyclerView
    private lateinit var adapter: NetworkAdapter

    private val LOCATION_PERMISSION_REQUEST = 1001
    private val NOTIFICATION_CHANNEL_ID = "evil_twin_alert"
    private val SCAN_INTERVAL_MS: Long = 30_000 // 30 seconds

    private val handler = Handler(Looper.getMainLooper())
    private val periodicScanRunnable = object : Runnable {
        override fun run() {
            if (!isFinishing) {
                if (checkPermissionsForScan()) startWifiScan()
                handler.postDelayed(this, SCAN_INTERVAL_MS)
            }
        }
    }

    // Track previous detections for stability
    private val suspiciousHistory = mutableMapOf<String, Int>()
    private val HISTORY_MAX = 5
    private val ALERT_THRESHOLD = 8

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        wifiManager = applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
        recyclerView = findViewById(R.id.rvNetworks)
        recyclerView.layoutManager = LinearLayoutManager(this)
        adapter = NetworkAdapter()
        recyclerView.adapter = adapter

        findViewById<Button>(R.id.btnScan).setOnClickListener {
            if (checkPermissionsForScan()) startWifiScan()
        }

        createNotificationChannel()
    }

    override fun onResume() {
        super.onResume()
        handler.post(periodicScanRunnable)
    }

    override fun onPause() {
        super.onPause()
        handler.removeCallbacks(periodicScanRunnable)
    }

    override fun onDestroy() {
        super.onDestroy()
        handler.removeCallbacksAndMessages(null)
    }

    // -------------------------------
    // Permission Handling
    // -------------------------------
    private fun checkPermissionsForScan(): Boolean {
        val required = mutableListOf<String>()
        val permissions = arrayOf(
            Manifest.permission.ACCESS_FINE_LOCATION,
            Manifest.permission.ACCESS_COARSE_LOCATION,
            Manifest.permission.CHANGE_WIFI_STATE
        )

        for (perm in permissions) {
            if (ContextCompat.checkSelfPermission(this, perm) != PackageManager.PERMISSION_GRANTED) {
                required.add(perm)
            }
        }

        return if (required.isNotEmpty()) {
            ActivityCompat.requestPermissions(this, required.toTypedArray(), LOCATION_PERMISSION_REQUEST)
            false
        } else true
    }

    override fun onRequestPermissionsResult(
        requestCode: Int, permissions: Array<out String>, grantResults: IntArray
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == LOCATION_PERMISSION_REQUEST) {
            if (grantResults.isNotEmpty() && grantResults.all { it == PackageManager.PERMISSION_GRANTED }) {
                startWifiScan()
            } else {
                Toast.makeText(this, "Location/Wi-Fi permissions are required", Toast.LENGTH_LONG).show()
            }
        }
    }

    // -------------------------------
    // Wi-Fi Scanning
    // -------------------------------
    private fun startWifiScan() {
        try {
            @Suppress("DEPRECATION")
            if (!wifiManager.isWifiEnabled) {
                Toast.makeText(this, "Please enable Wi-Fi", Toast.LENGTH_SHORT).show()
                return
            }

            @Suppress("DEPRECATION")
            wifiManager.startScan()
            val results: MutableList<ScanResult> = wifiManager.scanResults.toMutableList()
            adapter.submitList(results)
            detectEvilTwinAndHandle(results)
        } catch (se: SecurityException) {
            Toast.makeText(this, "Missing permission for Wi-Fi scan", Toast.LENGTH_SHORT).show()
        }
    }

    // -------------------------------
    // Evil Twin Detection Logic
    // -------------------------------
    private fun detectEvilTwinAndHandle(results: List<ScanResult>) {
        val ssidMap = mutableMapOf<String, MutableList<ScanResult>>()
        for (r in results) {
            val ssid = r.SSID ?: continue
            if (ssid.isBlank()) continue
            ssidMap.getOrPut(ssid) { mutableListOf() }.add(r)
        }

        val suspicious = mutableListOf<String>()
        for ((ssid, list) in ssidMap) {
            val previousCount = suspiciousHistory[ssid] ?: 0
            val score = computeSuspicionScore(ssid, list, previousCount)

            if (score >= ALERT_THRESHOLD) suspicious.add(ssid)
            suspiciousHistory[ssid] = (previousCount + 1).coerceAtMost(HISTORY_MAX)
        }

        if (suspicious.isEmpty()) return

        val connInfo: WifiInfo? = try { wifiManager.connectionInfo } catch (_: Exception) { null }
        val currentSsid = connInfo?.ssid?.removeSurrounding("\"") ?: ""
        val currentBssid = connInfo?.bssid

        for (ssid in suspicious) {
            if (ssid == currentSsid) {
                attemptDisconnectFromCurrentNetwork(ssid, currentBssid)
            } else {
                sendDisconnectSuggestionNotification(ssid, "Potential Evil Twin nearby: multiple APs with same SSID.")
            }
        }
    }

    // -------------------------------
    // Risk Analysis Helpers
    // -------------------------------
    private fun getOUIFromBssid(bssid: String): String {
        return bssid.replace(":", "").take(6).uppercase()
    }

    private fun allSameVendor(bssids: Set<String>): Boolean {
        if (bssids.size <= 1) return true
        val ous = bssids.map { getOUIFromBssid(it) }.toSet()
        return ous.size == 1
    }

    private fun isSecurityConsistent(resultsForSsid: List<ScanResult>): Boolean {
        val secSet = resultsForSsid.map { (it.capabilities ?: "").uppercase() }.toSet()
        return secSet.size == 1 || secSet.all { it.contains("WPA") }
    }

    private fun computeSuspicionScore(
        ssid: String,
        resultsForSsid: List<ScanResult>,
        previousCount: Int
    ): Int {
        var score = 0
        val bssids = resultsForSsid.mapNotNull { it.BSSID }.toSet()
        if (bssids.size <= 1) return 0
        score += (bssids.size - 1) * 2
        if (!isSecurityConsistent(resultsForSsid)) score += 5
        if (!allSameVendor(bssids)) score += 3 else score -= 2
        if (previousCount >= 2) score += 3
        if (resultsForSsid.any { (it.capabilities ?: "").uppercase().contains("WEP") }) score += 6
        return score.coerceAtLeast(0).coerceAtMost(20)
    }

    // -------------------------------
    // Auto Disconnect + Notifications
    // -------------------------------
    private fun attemptDisconnectFromCurrentNetwork(ssid: String, bssid: String?) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            try {
                @Suppress("DEPRECATION")
                if (wifiManager.disconnect()) {
                    sendSimpleNotification("Disconnected from $ssid", "Potential Evil Twin network avoided.")
                } else {
                    sendDisconnectSuggestionNotification(ssid, "Please disconnect manually.")
                }
            } catch (e: SecurityException) {
                sendDisconnectSuggestionNotification(ssid, "Missing permission to disconnect.")
            }
        } else {
            sendDisconnectSuggestionNotification(
                ssid,
                "Potential Evil Twin detected. Tap to open Wi-Fi settings and disconnect."
            )
        }
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val name = "Evil Twin Alerts"
            val description = "Alerts for suspicious Wi-Fi networks"
            val channel = NotificationChannel(
                NOTIFICATION_CHANNEL_ID,
                name,
                NotificationManager.IMPORTANCE_HIGH
            )
            channel.description = description
            val nm = getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(channel)
        }
    }

    private fun sendSimpleNotification(title: String, text: String) {
        val builder = NotificationCompat.Builder(this, NOTIFICATION_CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle(title)
            .setContentText(text)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.notify((title + text).hashCode(), builder.build())
    }

    private fun sendDisconnectSuggestionNotification(ssid: String, reason: String) {
        val openSettingsIntent = Intent(Settings.ACTION_WIFI_SETTINGS)
        val pending = PendingIntent.getActivity(
            this, 0, openSettingsIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val builder = NotificationCompat.Builder(this, NOTIFICATION_CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle("Suspicious Wi-Fi: $ssid")
            .setContentText(reason)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .setContentIntent(pending)

        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(("suggest:$ssid").hashCode(), builder.build())
    }
}
