# Lantao for Android (JNI & AAR Integration Guide)

This directory contains the Rust JNI shared library (`android/lantao-android` -> `liblantao_android.so`) and Kotlin/Gradle Android Library wrapper (`android/lib`) for embedding Lantao directly inside an Android proxy app such as **Libra**.

## Platform & ABI Requirements

- **Minimum SDK**: `minSdk = 26` (Android 8.0, `aarch64-linux-android26` / `x86_64-linux-android26`)
- **Supported ABIs**:
  - `arm64-v8a` (required for physical Android devices)
  - `x86_64` (optional, for Android Emulator)
- **Android 15+ 16KB Page Size Compliance**:
  - `liblantao_android.so` is linked with `-Wl,-z,max-page-size=16384` (both via `android/lantao-android/build.rs` and `scripts/build-android.sh`), ensuring every ELF `PT_LOAD` segment has `p_align >= 0x4000` (16384 bytes).
  - In your app's `build.gradle.kts`, keep uncompressed 16KB-aligned native libraries enabled:
    ```kotlin
    android {
        packaging {
            jniLibs {
                useLegacyPackaging = false
            }
        }
    }
    ```
- **Routing Loop Prevention**:
  - Every outbound TCP, UDP, and QUIC socket created by Lantao invokes `protectCallback.protect(fd)` **before** binding or connecting.
  - If `protect(fd)` returns `false` or throws a Java exception, the socket is rejected immediately and never enters the tunnel.
- **Zero File I/O / Zero Unused Admin Port**:
  - Runs 100% from in-memory JSON / `lantao://` links (`cert_der` in memory, no `.crt` or `.toml` files needed).
  - The local admin port (`38881`) is **disabled by default** on Android unless `admin_listen` is explicitly set.
- **Logcat Integration**:
  - Native Rust `tracing` events are bridged to Android Logcat via `__android_log_write` under tag **`LantaoProxy`**.

---

## Integration Option A: Prebuilt GitHub Release Archive (`lantao-proxy-android-jni.tar.gz`)

Every tagged GitHub Release (`v*`) publishes `lantao-proxy-android-jni.tar.gz` containing:

```text
lantao-proxy-android-jni/
├── jniLibs/
│   ├── arm64-v8a/liblantao_android.so
│   └── x86_64/liblantao_android.so
├── LantaoProxy.kt
├── consumer-rules.pro
└── android/README.md
```

1. Copy `jniLibs/` into `app/src/main/jniLibs/`.
2. Copy `LantaoProxy.kt` into `app/src/main/kotlin/io/lantao/android/LantaoProxy.kt` (keep package `io.lantao.android` unchanged so JNI symbol resolution matches!).
3. Append `consumer-rules.pro` to your app's `proguard-rules.pro` (required when `isMinifyEnabled = true` so R8 keeps `LantaoProxy` native methods and `ProtectCallback.protect(int)`).
4. Set `abiFilters += listOf("arm64-v8a", "x86_64")` and `packaging { jniLibs { useLegacyPackaging = false } }` in your app's `build.gradle.kts`.

## Integration Option B: Gradle Library Module / `.aar` (`android/lib`)

1. Build the native `.so` libraries into `android/lib/src/main/jniLibs/` (the script also
   verifies 16KB ELF alignment and that the JNI exports match `LantaoProxy.kt`):
   ```bash
   ./scripts/build-android.sh --abis arm64-v8a,x86_64
   ```
2. Build an `.aar` directly (the Gradle wrapper is pinned to Gradle 8.9):
   ```bash
   cd android/lib
   ./gradlew assembleRelease
   # Output: android/lib/build/outputs/aar/lantao-android-release.aar
   ```
   To compile only the Kotlin bridge (as CI does):
   ```bash
   cd android/lib
   ./gradlew compileReleaseKotlin
   ```
   Or include `android/lib` as a Gradle composite build in Libra's `settings.gradle.kts`:
   ```kotlin
   includeBuild("../Lantao/android/lib")
   ```
   `android/lib` automatically ships `consumer-rules.pro`, `minSdk = 26`, `abiFilters`, and `useLegacyPackaging = false`.

---

## Kotlin Service Usage Example (Libra)

```kotlin
import android.net.VpnService
import android.util.Log
import io.lantao.android.LantaoProxy
import org.json.JSONObject

class LibraProxyService : VpnService() {
    @Volatile
    private var lantaoHandle: Long = 0L

    fun startLantaoProxy(lantaoLink: String) {
        val configJson = JSONObject().apply {
            put("link", lantaoLink)
            // Use port 0 for an ephemeral loopback port, or e.g. 10808 for a fixed port.
            put("listen_port", 0)
            put("fast_path", true)
            put("log_level", "info")
        }.toString()

        // Waits for the local SOCKS5/HTTP listener and, if enabled, protected QUIC sockets.
        val handle = LantaoProxy.start(configJson) { fd ->
            protect(fd)
        }
        // Alternative 1-liner helper:
        // val handle = LantaoProxy.startWithVpnService(configJson, this)

        lantaoHandle = handle
        val socksPort = LantaoProxy.getPort(handle)
        Log.i("LibraProxy", "Lantao listening on 127.0.0.1:$socksPort")

        // Point your TUN-to-SOCKS5 forwarder (e.g. tun2socks / hev-socks5-tunnel) to:
        //   127.0.0.1:$socksPort  (supports SOCKS5 CONNECT, SOCKS5 UDP ASSOCIATE, and HTTP CONNECT)
    }

    fun queryStatus(): String {
        val handle = lantaoHandle
        return if (handle != 0L) LantaoProxy.statusJson(handle) else "{}"
    }

    override fun onDestroy() {
        val handle = lantaoHandle
        lantaoHandle = 0L
        if (handle != 0L) {
            // Idempotent: cancels active sessions, shuts down the Tokio runtime, and frees JNI GlobalRefs.
            LantaoProxy.stop(handle)
        }
        super.onDestroy()
    }
}
```

### Convenience API

```kotlin
// Quick start directly from a lantao:// link
val handle = LantaoProxy.startWithLink(
    link = "lantao://...",
    socksListen = "127.0.0.1:10808",
    protectCallback = LantaoProxy.ProtectCallback { fd -> service.protect(fd) },
)
```

### Error Handling & Thread Safety

- `LantaoProxy.start(...)` throws:
  - `IllegalArgumentException` on malformed JSON, invalid `lantao://` link, invalid DER certificate, invalid config options, or an invalid callback object.
  - `IllegalStateException` on socket bind failure, `protect(fd)` rejection during startup, or runtime initialization failure.
- `protect(fd)` is invoked from native Tokio worker threads (`lantao-worker`), which automatically attach via `AttachCurrentThread` and detach via `DetachCurrentThread` when the worker thread exits.
- `LantaoProxy.stop(handle)` is idempotent, signals `stopped` before cancelling the runtime, waits for worker teardown, and only deletes the JNI `GlobalRef` after shutdown finishes.

---

## `configJson` Schema Reference

Provide **either** `link` **or** explicit server credentials (`server`, `token`, and one of `certificate` / `cert_der_base64` / `cert_file`). New links use `lantao://`; legacy `otter://` links remain supported for import.

| Field | Type | Default | Description |
|---|---|---|---|
| `link` | `string` | — | `lantao://...` node link (encodes `server`, `server_name`, `token`, DER `certificate`, and `enable_quic`). |
| `server` | `string` | — | Server `host:port` (bare IPv4, `[IPv6]:port`, or domain). Bare IPs skip DNS resolution completely. |
| `server_name` | `string` | Host of `server` | TLS/QUIC SNI server name. Optional when `server` is a bare IP or domain. |
| `token` | `string` | — | Shared HMAC-SHA256 authentication token. |
| `certificate` / `cert_der_base64` | `string` | — | Base64-encoded (standard or URL-safe, padded or unpadded) pinned server DER X.509 certificate. |
| `cert_file` | `string` | — | Optional filesystem path to a DER certificate file if `certificate` / `cert_der_base64` is omitted. |
| `socks_listen` | `string` | `"127.0.0.1:1080"` | Local mixed SOCKS5 + HTTP proxy listen address (`127.0.0.1:0` for ephemeral port). Takes precedence over `listen_port`. |
| `listen_port` | `integer` (`u16`) | — | Shorthand for `socks_listen = "127.0.0.1:<listen_port>"`. Supports `0` (query actual port via `LantaoProxy.getPort(handle)`). |
| `admin_listen` | `string` | *(disabled)* | Optional local admin listener address. When omitted or empty, `enable_admin` is set to `false` so port `38881` is not bound. |
| `enable_quic` | `boolean` | From link / `true` | Enable the QUIC (`h3` ALPN, BBR) carrier. Setting `false` skips QUIC sockets at startup and defaults `prefer_quic` to `false`. Each outbound TCP socket still calls the supplied `protect(fd)` callback before connecting. |
| `prefer_quic` | `boolean` | Matches `enable_quic` | Prefer QUIC over TCP/TLS+Mux as primary carrier. |
| `enable_tcp` | `boolean` | `true` | Enable TCP/TLS carrier. At least one of `enable_tcp` or `enable_quic` must be `true`. |
| `enable_mux` | `boolean` | `true` | Multiplex TCP/TLS streams over pooled 4 MiB-window `MuxClient` connections. |
| `fast_path` | `boolean` | `true` | Use 0-RTT `Mode::Direct` fast path (`false` enables resumable `Mode::Tcp`). |
| `allow_udp_tcp_fallback` | `boolean` | `true` | Allow SOCKS5 `UDP ASSOCIATE` fallback over TCP/TLS when QUIC is unavailable. |
| `allow_non_loopback_listen` | `boolean` | `false` | Explicit opt-in to binding the unauthenticated local proxy/admin listeners beyond loopback. |
| `tls13_only` | `boolean` | `true` | Restrict TCP/TLS connections to TLS 1.3. |
| `padding_max_bytes` | `integer` | `256` | Max random handshake/control padding bytes (`0..=4096`). |
| `quic_cooldown_secs` | `integer` | `60` | Cooldown seconds before retrying QUIC after UDP/QUIC failure (`0` disables). |
| `quic_idle_timeout_secs` | `integer` | `30` | QUIC connection idle timeout in seconds (`> 0`). |
| `quic_keepalive_secs` | `integer` | `5` | QUIC keepalive interval in seconds (`> 0` and `< quic_idle_timeout_secs`). |
| `quic_stream_receive_window_bytes` | `integer` | `8388608` (8 MiB) | Optional override, 256 KiB–16 MiB. |
| `quic_receive_window_bytes` | `integer` | `33554432` (32 MiB) | Optional override, at least the stream receive window and at most 128 MiB. |
| `quic_send_window_bytes` | `integer` | `16777216` (16 MiB) | Optional override, 256 KiB–128 MiB. |
| `log_level` | `string` | `"info"` | Logcat filter level (`"error"`, `"warn"`, `"info"`, `"debug"`, `"trace"`, or full `EnvFilter` directive). |

Android keeps **8M/32M/16M** windows when these JSON fields are omitted, including when importing a named `lantao://` link. Advanced callers may explicitly set `16777216` / `67108864` / `33554432` for **16M/64M/32M**; validation uses the same bounds as desktop TOML. Configure both ends together, especially server `quic_send_window_bytes = 33554432`, to avoid download bottlenecks. Desktop/server setup and one-click scripts support `--quic-window-profile high`.

Custom node names are stored in the link payload and displayed after `#`; importing a link still ignores arbitrary fragment text. Set a name with server deployment `--node-name "香港-01"`, rename later with `bootstrap.sh server --set-name`, `deploy-server.sh --set-name`, or `lantao-server set-name --name`, or use interactive server menu item **11**. Use `--clear-name` (scripts) or `set-name --clear` to revert to SNI/IP without changing credentials or restarting the server.

---

## C-ABI Reference (Non-JNI / JNA / Custom FFI Callers)

`liblantao_android.so` also exports plain C symbols:

```c
#include <stdint.h>

typedef int (*LantaoProtectFn)(int fd, void *user_data);

// Returns positive handle (>= 1) on success, or 0 on failure (sets *err_out if non-NULL).
int64_t lantao_android_start(
    const char *config_json,
    LantaoProtectFn protect_cb,
    void *user_data,
    char **err_out
);

void lantao_android_stop(int64_t handle);
int32_t lantao_android_port(int64_t handle);
char *lantao_android_status_json(int64_t handle); // Caller frees with lantao_android_free_string
void lantao_android_free_string(char *ptr);
```

---

## Building from Source & Verifying 16KB Alignment

### Prerequisites

1. Install Android NDK (r26+ recommended) and set `ANDROID_NDK_HOME`.
2. Add Rust Android targets:
   ```bash
   rustup target add aarch64-linux-android x86_64-linux-android
   ```

### Build Command

```bash
# Default: arm64-v8a only (API 26, release, 16KB aligned)
./scripts/build-android.sh

# Both real device (arm64-v8a) and emulator (x86_64), copying to android/lib/src/main/jniLibs/
./scripts/build-android.sh --abis arm64-v8a,x86_64 --api 26

# Also mirror .so outputs to a custom directory:
./scripts/build-android.sh --abis arm64-v8a,x86_64 --out ./dist/jniLibs
```

`scripts/build-android.sh` automatically uses `cargo-ndk` when installed, or falls back directly to the `$ANDROID_NDK_HOME` LLVM toolchain (`CC_*`, `AR_*`, `CARGO_TARGET_*_LINKER`, `-Wl,-z,max-page-size=16384`).

### Manual 16KB Page Size Verification

`scripts/build-android.sh` verifies every built `.so` automatically. You can also verify any `.so` manually:

```bash
./scripts/build-android.sh --verify-only android/lib/src/main/jniLibs/arm64-v8a/liblantao_android.so

# Or directly with llvm-readelf / readelf (every PT_LOAD Align must be >= 0x4000):
llvm-readelf -lW android/lib/src/main/jniLibs/arm64-v8a/liblantao_android.so | grep LOAD
```
