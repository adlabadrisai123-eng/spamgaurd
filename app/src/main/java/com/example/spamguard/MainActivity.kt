package com.example.spamguard

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.view.Gravity
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.Switch
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat

class MainActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            setPadding(48, 48, 48, 48)
        }

        val status = TextView(this).apply {
            text = "Protection is off"
            textSize = 18f
        }
        val enableSwitch = Switch(this).apply {
            text = "Enable SMS protection"
            isChecked = preferences().getBoolean("protection_enabled", false)
            setOnCheckedChangeListener { _, enabled ->
                preferences().edit().putBoolean("protection_enabled", enabled).apply()
                status.text = if (enabled) "Protection is on" else "Protection is off"
            }
        }
        val permissionButton = Button(this).apply {
            text = "Grant SMS and notification permissions"
            setOnClickListener { requestRequiredPermissions() }
        }
        val backendUrl = EditText(this).apply {
            hint = "Backend URL (for example, http://10.0.2.2:8000)"
            setText(preferences().getString("backend_url", ""))
        }
        val apiToken = EditText(this).apply {
            hint = "SpamGuard API token"
            setText(preferences().getString("api_token", ""))
        }
        val saveButton = Button(this).apply {
            text = "Save backend connection"
            setOnClickListener {
                preferences().edit()
                    .putString("backend_url", backendUrl.text.toString().trim())
                    .putString("api_token", apiToken.text.toString().trim())
                    .apply()
                status.text = "Backend connection saved"
            }
        }
        val explanation = TextView(this).apply {
            text = "SpamGuard analyzes incoming SMS on this device and shows a reminder for possible spam. " +
                "It does not silently delete messages. Backend delivery sends only sender and message text " +
                "when a backend URL and API token are configured."
            textSize = 16f
        }

        root.addView(status)
        root.addView(enableSwitch)
        root.addView(permissionButton)
        root.addView(backendUrl)
        root.addView(apiToken)
        root.addView(saveButton)
        root.addView(explanation)
        setContentView(root)

        status.text = if (enableSwitch.isChecked) "Protection is on" else "Protection is off"
    }

    private fun preferences() =
        getSharedPreferences("spam_guard", Context.MODE_PRIVATE)

    private fun requestRequiredPermissions() {
        val permissions = mutableListOf(Manifest.permission.RECEIVE_SMS, Manifest.permission.READ_SMS)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            permissions += Manifest.permission.POST_NOTIFICATIONS
        }
        val missing = permissions.filter {
            ContextCompat.checkSelfPermission(this, it) != PackageManager.PERMISSION_GRANTED
        }
        if (missing.isNotEmpty()) {
            ActivityCompat.requestPermissions(this, missing.toTypedArray(), REQUEST_CODE)
        }
    }

    companion object {
        private const val REQUEST_CODE = 100
    }
}
