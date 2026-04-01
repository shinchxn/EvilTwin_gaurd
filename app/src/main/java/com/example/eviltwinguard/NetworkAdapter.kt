package com.example.eviltwinguard

import android.net.wifi.ScanResult
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.RecyclerView

class NetworkAdapter(private val allResults: List<ScanResult> = emptyList()) :
    ListAdapter<ScanResult, NetworkAdapter.NetworkViewHolder>(DiffCallback()) {

    class NetworkViewHolder(itemView: View) : RecyclerView.ViewHolder(itemView) {
        private val ssidText: TextView = itemView.findViewById(R.id.tvSSID)
        private val securityText: TextView = itemView.findViewById(R.id.tvSecurity)
        private val riskText: TextView = itemView.findViewById(R.id.tvRisk)

        fun bind(item: ScanResult, allResults: List<ScanResult>) {
            ssidText.text = item.SSID.ifBlank { "(Hidden SSID)" }

            // Identify security type
            val capabilities = item.capabilities.uppercase()
            val security = when {
                "WPA3" in capabilities -> "WPA3"
                "WPA2" in capabilities -> "WPA2"
                "WPA" in capabilities -> "WPA"
                "WEP" in capabilities -> "WEP"
                else -> "Open"
            }
            securityText.text = security

            // --- 🛡️ RISK DETECTION LOGIC ---
            val duplicateCount = allResults.count { it.SSID == item.SSID && it.BSSID != item.BSSID }

            val risk: String
            val color: Int

            when {
                duplicateCount > 0 -> {
                    // Possible Evil Twin
                    risk = "⚠ Suspicious (Evil Twin?)"
                    color = itemView.context.getColor(android.R.color.holo_orange_dark)
                }
                security.contains("OPEN") || security.contains("WEP") -> {
                    risk = "🚨 High Risk"
                    color = itemView.context.getColor(android.R.color.holo_red_dark)
                }
                else -> {
                    risk = "✔ Safe"
                    color = itemView.context.getColor(android.R.color.holo_green_dark)
                }
            }

            riskText.text = risk
            riskText.setTextColor(color)
        }
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): NetworkViewHolder {
        val view = LayoutInflater.from(parent.context).inflate(R.layout.item_network, parent, false)
        return NetworkViewHolder(view)
    }

    override fun onBindViewHolder(holder: NetworkViewHolder, position: Int) {
        holder.bind(getItem(position), allResults)
    }

    class DiffCallback : DiffUtil.ItemCallback<ScanResult>() {
        override fun areItemsTheSame(oldItem: ScanResult, newItem: ScanResult): Boolean =
            oldItem.BSSID == newItem.BSSID

        override fun areContentsTheSame(oldItem: ScanResult, newItem: ScanResult): Boolean =
            oldItem.SSID == newItem.SSID && oldItem.capabilities == newItem.capabilities
    }
}
