package io.otterproxy.android

import android.net.VpnService
import org.json.JSONObject

/**
 * JNI bridge for embedding Otter Proxy inside an Android app (e.g. a [VpnService]).
 *
 * Every outbound TCP, UDP, and QUIC socket opened by Otter Proxy invokes
 * [ProtectCallback.protect] before connecting or binding so VPN apps can call
 * [VpnService.protect] and prevent VPN routing loops.
 */
object OtterProxy {
    init {
        System.loadLibrary("otter_android")
    }

    /**
     * Callback invoked from native Tokio worker threads before an outbound socket connects
     * or binds. Return `true` if the file descriptor was protected (e.g. via
     * [VpnService.protect]), or `false` to reject the socket.
     *
     * Implementations must stay fast and non-blocking and must not re-entrantly call
     * [OtterProxy.start], [OtterProxy.stop], [OtterProxy.getPort], or [OtterProxy.statusJson].
     */
    fun interface ProtectCallback {
        fun protect(fd: Int): Boolean
    }

    /**
     * Starts an Otter Proxy client instance from a JSON configuration string.
     *
     * Blocks until the local mixed SOCKS5/HTTP listener is bound and initial outbound UDP
     * sockets are protected, then returns a positive handle (`>= 1`).
     *
     * @throws IllegalArgumentException if [configJson], the `otter://` link, certificate,
     *   or callback signature is invalid.
     * @throws IllegalStateException if listener bind, `protect(fd)`, or runtime startup fails.
     */
    @JvmStatic
    external fun start(configJson: String, protectCallback: ProtectCallback?): Long

    /**
     * Stops a running Otter Proxy instance and releases all sockets, worker threads,
     * and JNI references. Idempotent and safe to call with `0L`.
     */
    @JvmStatic
    external fun stop(handle: Long)

    /**
     * Returns the bound local SOCKS5/HTTP port for [handle], or `0` if [handle] is not active.
     * Useful when starting with `listen_port: 0` or `socks_listen: "127.0.0.1:0"`.
     */
    @JvmStatic
    external fun getPort(handle: Long): Int

    /**
     * Returns a JSON snapshot of active TCP sessions and UDP associations for [handle],
     * or `"{}"` if [handle] is not active.
     */
    @JvmStatic
    external fun statusJson(handle: Long): String

    /**
     * Convenience helper that starts an Otter Proxy client from an `otter://...` node link.
     */
    @JvmStatic
    fun startWithLink(
        link: String,
        socksListen: String = "127.0.0.1:1080",
        protectCallback: ProtectCallback? = null,
    ): Long {
        val config = JSONObject().apply {
            put("link", link)
            put("socks_listen", socksListen)
        }
        return start(config.toString(), protectCallback)
    }

    /**
     * Convenience helper that binds [VpnService.protect] as the socket protection callback.
     */
    @JvmStatic
    fun startWithVpnService(
        configJson: String,
        vpnService: VpnService,
    ): Long = start(configJson, ProtectCallback { fd -> vpnService.protect(fd) })
}
