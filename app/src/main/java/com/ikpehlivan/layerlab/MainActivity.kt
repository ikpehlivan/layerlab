package com.ikpehlivan.layerlab

import android.app.Activity
import android.graphics.Color
import android.graphics.Typeface
import android.os.Bundle
import android.text.InputType
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import com.ikpehlivan.layerlab.guard.Guards
import com.ikpehlivan.layerlab.guard.Report
import com.ikpehlivan.layerlab.guard.Util
import com.ikpehlivan.layerlab.net.Api
import okhttp3.Request
import java.util.UUID

class MainActivity : Activity() {
    private val bg = Color.parseColor("#0A0A0A")
    private val red = Color.parseColor("#E5322D")
    private val fg = Color.parseColor("#F2F2F2")
    private val dim = Color.parseColor("#8A8A8A")

    private lateinit var console: TextView
    private lateinit var ipBox: EditText
    private lateinit var fetchBtn: Button

    @Volatile
    private var report: Report? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.statusBarColor = bg
        setContentView(buildUi())
    }

    override fun onResume() {
        super.onResume()
        runProbes()
    }

    private fun dp(v: Int) = (v * resources.displayMetrics.density).toInt()

    private fun label(t: String, size: Float, color: Int, bold: Boolean = false) = TextView(this).apply {
        text = t
        textSize = size
        setTextColor(color)
        typeface = Typeface.create(Typeface.MONOSPACE, if (bold) Typeface.BOLD else Typeface.NORMAL)
    }

    private fun button(t: String, onClick: () -> Unit) = Button(this).apply {
        text = t
        setTextColor(fg)
        setBackgroundColor(red)
        typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
        setOnClickListener { onClick() }
    }

    private fun buildUi(): View {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(bg)
            setPadding(dp(18), dp(40), dp(18), dp(18))
        }
        root.addView(label("LAYERLAB // L${BuildConfig.LEVEL}", 24f, red, true))
        root.addView(label("client-side defense lab", 12f, dim))

        ipBox = EditText(this).apply {
            setText("10.0.2.2")
            hint = "lab server ip"
            setTextColor(fg)
            setHintTextColor(dim)
            typeface = Typeface.MONOSPACE
            inputType = InputType.TYPE_CLASS_TEXT
        }
        root.addView(ipBox)

        val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val probeBtn = button("RE-PROBE") { runProbes() }
        fetchBtn = button("FETCH FLAG") { fetch() }
        val lp = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { setMargins(0, dp(8), dp(8), dp(8)) }
        row.addView(probeBtn, lp)
        row.addView(fetchBtn, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { setMargins(0, dp(8), 0, dp(8)) })
        root.addView(row)

        console = label("", 12f, fg)
        val scroll = ScrollView(this).apply { addView(console) }
        root.addView(scroll, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f))
        return root
    }

    private fun append(s: String) {
        console.append(s + "\n")
    }

    private fun maskLine(name: String, mask: Int, bits: Array<String>): String =
        if (mask == 0) "[ ok ] $name"
        else "[ !! ] $name 0x${mask.toString(16)} " +
            bits.indices.filter { mask and (1 shl it) != 0 }.joinToString(",") { bits[it] }

    private fun runProbes() {
        fetchBtn.isEnabled = false
        console.text = ""
        append("probing...")
        Thread {
            val r = Guards.collect(this)
            report = r
            val allowed = Guards.allow(r)
            runOnUiThread {
                console.text = ""
                append(maskLine("root    ", r.root, arrayOf("su-bin", "test-keys", "root-app", "props", "su-exec", "rw-system")))
                append(maskLine("emulator", r.emu, arrayOf("fingerprint", "hardware", "model", "vendor", "qemu-files", "qemu-prop")))
                if (BuildConfig.LEVEL >= 2) {
                    append(maskLine("frida   ", r.frida, arrayOf("port", "maps", "threads", "fds")))
                    append(maskLine("tamper  ", r.tamper, arrayOf("debuggable", "debugger", "signature")))
                }
                if (BuildConfig.LEVEL >= 3) {
                    append(maskLine("native  ", r.nat, arrayOf("su-file", "mounts", "maps", "threads", "qemu-dev", "qemu-prop")))
                }
                append("")
                if (allowed) {
                    append("VERDICT: CLEAN")
                    fetchBtn.isEnabled = true
                } else {
                    append("VERDICT: BLOCKED")
                    if (BuildConfig.LEVEL >= 2) Guards.die("verdict") else append("(L1: istek devre disi)")
                }
            }
        }.start()
    }

    private fun fetch() {
        val r = report ?: return
        val ip = ipBox.text.toString().trim()
        append("\n> GET /l${BuildConfig.LEVEL}/flag")
        Thread {
            val out = try {
                val client = Api.client(this, BuildConfig.LEVEL, ip)
                val nonce = UUID.randomUUID().toString()
                val key = Guards.attestKey(r)
                val req = Request.Builder()
                    .url("https://${Api.HOST}:${Api.PORT}/l${BuildConfig.LEVEL}/flag?nonce=$nonce")
                    .header("X-Attest", Util.hmacHex(key, nonce))
                    .build()
                client.newCall(req).execute().use { "HTTP ${it.code}\n${it.body?.string()}" }
            } catch (e: Throwable) {
                "ERR ${e.javaClass.simpleName}: ${e.message}"
            }
            runOnUiThread { append(out) }
        }.start()
    }
}
