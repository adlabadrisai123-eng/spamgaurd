package com.example.spamguard

import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build
import android.provider.Telephony
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

class SmsReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Telephony.Sms.Intents.SMS_RECEIVED_ACTION) return

        val preferences = context.getSharedPreferences("spam_guard", Context.MODE_PRIVATE)
        if (!preferences.getBoolean("protection_enabled", false)) return

        val messages = Telephony.Sms.Intents.getMessagesFromIntent(intent)
        val body = messages.joinToString(separator = "") { it.messageBody.orEmpty() }
        val sender = messages.firstOrNull()?.originatingAddress.orEmpty()
        val externalId = "${sender}-${messages.firstOrNull()?.timestampMillis ?: System.currentTimeMillis()}"

        if (body.isBlank()) return

        sendToBackend(context, externalId, sender, body)
        if (!SpamClassifier.isLikelySpam(body)) return

        createChannel(context)
        val notification = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle("Possible spam message detected")
            .setContentText("Review the message before taking action.")
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .build()

        NotificationManagerCompat.from(context).notify(System.currentTimeMillis().toInt(), notification)
    }

    private fun sendToBackend(context: Context, externalId: String, sender: String, body: String) {
        val preferences = context.getSharedPreferences("spam_guard", Context.MODE_PRIVATE)
        val backendUrl = preferences.getString("backend_url", "").orEmpty().trimEnd('/')
        val token = preferences.getString("api_token", "").orEmpty()
        if (backendUrl.isBlank() || token.isBlank()) return

        Thread {
            try {
                val connection = URL("$backendUrl/api/sms/incoming").openConnection() as HttpURLConnection
                connection.requestMethod = "POST"
                connection.setRequestProperty("Content-Type", "application/json")
                connection.setRequestProperty("Authorization", "Bearer $token")
                connection.doOutput = true
                val payload = JSONObject()
                    .put("external_message_id", externalId)
                    .put("sender", sender)
                    .put("message", body)
                    .toString()
                connection.outputStream.use { it.write(payload.toByteArray()) }
                connection.responseCode
                connection.disconnect()
            } catch (_: Exception) {
                // Local notification remains available if backend delivery fails.
            }
        }.start()
    }

    private fun createChannel(context: Context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val channel = NotificationChannel(
            CHANNEL_ID,
            context.getString(R.string.channel_name),
            NotificationManager.IMPORTANCE_HIGH
        ).apply {
            description = context.getString(R.string.channel_description)
        }
        context.getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
    }

    companion object {
        private const val CHANNEL_ID = "spam_alerts"
    }
}
