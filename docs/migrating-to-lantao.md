# Migrating to Lantao

Lantao is the maintained continuation at
[Jeromeliaya/Lantao](https://github.com/Jeromeliaya/Lantao). The first Lantao
application release is **0.0.1**, with tag **v0.0.1**. The new version series is
independent of the earlier Otter package series; it does not downgrade the
carrier protocol. Git history, upstream attribution and the verified wire v3
contract are retained. See [NOTICE.md](../NOTICE.md).

## Updating Lantao 0.0.1 on Linux

Use v0.0.2 or newer for Linux x86_64/aarch64. The v0.0.1 GNU executables depend on
glibc through 2.34 and may fail before setup on older distributions. The corrective
release uses static musl executables and keeps the same wire protocol, command
names, configuration and credentials. Replace the binary using the
[recovery commands](../README.md#linux-release-compatibility-and-recovery), then
restart an existing service. If initial setup never completed, deploy with the
new bootstrap script. No forced setup or key rotation is needed.

## Names and distribution

| Interface | Lantao 0.0.1 |
| --- | --- |
| Source repository | `Jeromeliaya/Lantao` |
| Rust package / library | `lantao-proxy` / `lantao_proxy` |
| Commands | `lantao-server`, `lantao-client` |
| Desktop release archives | `lantao-proxy-<platform>.tar.gz` or `.zip` |
| Android archive / native library | `lantao-proxy-android-jni.tar.gz` / `liblantao_android.so` |
| Kotlin entry point | `io.lantao.android.LantaoProxy` |
| C entry points | `lantao_android_*` |
| Script environment variables | `LANTAO_*`, including `LANTAO_REPO` |
| Systemd services | `lantao-server.service`, `lantao-client.service` |
| Standalone deployment script | `lantao.sh` |

Published installation scripts, the static command generator and default asset
downloads all select `Jeromeliaya/Lantao`. Use Lantao's own release archives and
`SHA256SUMS`, rather than combining old Otter binaries with renamed scripts.
The local development folder can retain its old name; folder names do not select
the publication destination. The existing checkout's `origin` may still name
`famintt/otter-proxy`; use the explicitly configured Lantao remote for publishing.

## Invitations and wire compatibility

New exports use `lantao://`. Desktop and Android imports accept both `lantao://`
and the original `otter://`, with the same JSON payload fields, certificate pin
and token. Existing invitation JSON and TOML schemas remain supported. Old
clients do not automatically recognize the new URI scheme: for an old client,
use the original invitation JSON or an `otter://` link with the same payload.

The carrier remains `VERSION = 3`, with unchanged frame bodies, ALPN values and
HMAC domain bytes (`otter-hello-v3` / `otter-mux-v3`). The independent
[wire fixtures and specification](wire-v3.md) define this compatibility.

## Existing desktop installations

Lantao uses separate binary, service and configuration names. Scripts do not
silently rename or uninstall an existing Otter deployment. Before switching:

1. Back up the existing server/client TOML, invitation, certificate and private
   key. Keep tokens, node links and keys private.
2. Stop the old service or client before starting Lantao on the same TCP/UDP,
   SOCKS or local-admin ports. Disable the old client's system-proxy integration
   using its original management script so its backup can be restored correctly.
3. Copy the configuration into the desired Lantao directory. Preserve the token
   and certificate when keeping existing clients. Check `cert_file` and
   `key_file`: absolute paths must point to the copied files, while relative
   paths must resolve from the service's working directory.
4. Start the corresponding `lantao-server` / `lantao-client`, or use the Lantao
   scripts with an explicit existing configuration directory. Keep private-file
   permissions (`0600` on Unix), and verify both status and a real proxy request.
5. After the replacement works, disable the old service's automatic startup.
   Keep its backup until rollback is no longer needed.

Do not use setup's `--force` when preserving existing credentials. The new name
and version series do not require rotating tokens or certificates.

## Android integrations

Update the native library, Kotlin class/package, imports and R8 consumer rules
together; JNI symbol resolution depends on the class name. Replace
`io.otterproxy.android.OtterProxy` / `libotter_android.so` with
`io.lantao.android.LantaoProxy` / `liblantao_android.so`. The C symbol prefix is
also renamed to `lantao_android_`. Existing Android code must rebuild against
these new names; old Java/JNI/C binary interfaces are not aliases.

The JSON configuration contract, `VpnService.protect(fd)` callback behavior,
thread and handle lifetime rules, and 16 KiB native-page alignment requirement
remain in place. See the [Android guide](../android/README.md).
