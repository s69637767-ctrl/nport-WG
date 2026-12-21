# n!port WG

Modern WireGuard VPN client for Android with a Cloudflare WARP generator and AmneziaWG obfuscation support.

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

## Features

- **WireGuard Protocol** — Tunnel engine based on `amneziawg-go` with Android `VpnService`
- **Cloudflare WARP** — Register a free WARP device through the Cloudflare API and generate a ready-to-use config with Reserved bytes
- **AmneziaWG Obfuscation** — Optional WARP-compatible junk packets and first-packet (`I1`) DNS mask
- **Import** — Create tunnels from clipboard, QR code, `.conf` or `.zip` files
- **Traffic Statistics** — Monitor download/upload usage and latest handshake
- **Per-app Routing** — Include or exclude applications from a tunnel
- **Material UI** — Clean interface built with Material Components

## Limitations

- VLESS is not implemented in this application.
- Free WARP does not support location/country selection; the generator uses Cloudflare's default endpoint.

## Android

### Requirements

- Android SDK 24+ (Android 7.0+)
- Android NDK and CMake for native `wg-go`, `wg` and `wg-quick` libraries
- Java 17+
- Gradle Wrapper (Gradle 9.3.1)

### Building

```bash
git clone --recurse-submodules <repository-url>
cd nport-WG
./gradlew assembleDebug
```

Release builds use `ui/release.keystore` when present. Configure signing via environment variables:

```bash
export NPORT_KEYSTORE_PASSWORD=...
export NPORT_KEY_ALIAS=...
export NPORT_KEY_PASSWORD=...
./gradlew assembleRelease
```

## Roadmap

- [x] Fork wireguard-android and rebrand to n!port WG
- [x] Cloudflare WARP configuration generator
- [x] AmneziaWG obfuscation parameters for WARP
- [x] Import from clipboard, QR code and files
- [ ] VLESS protocol integration
- [ ] Subscription management
- [ ] Windows client

## License

Apache License 2.0 — see [COPYING](COPYING) for details. Bundled `wireguard-tools` remains under GPL-2.0 (see `tunnel/tools/wireguard-tools/COPYING`).

Based on [WireGuard Android](https://github.com/WireGuard/wireguard-android).

## Credits

- WireGuard project
- AmneziaWG project
- Original wireguard-android contributors
