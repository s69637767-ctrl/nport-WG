# n!port WG

**Modern VPN client with WARP & VLESS support for Android & Windows**

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

## 🚀 Features

- **WireGuard Protocol** — Fast, modern VPN protocol
- **Cloudflare WARP** — Generate and manage WARP configurations with country selection
- **VLESS Support** — Advanced proxy protocol support
- **Modern UI** — Clean, intuitive interface inspired by Happ
- **Traffic Statistics** — Monitor download/upload usage
- **Subscription Management** — Auto-update configurations
- **Cross-platform** — Android now, Windows coming soon

## 📱 Android Version

### Building

```bash
$ git clone --recurse-submodules https://github.com/s69637767-ctrl/nport-WG.git
$ cd nport-WG
$ ./gradlew assembleRelease
```

### Requirements

- Android SDK 24+ (Android 7.0+)
- Java 17
- Gradle 8.x

## 🎨 Color Scheme

Primary: `#00A287`  
Secondary: `#1E796A`  
Accent: `#006957`  
Highlight: `#34D0B6`

## 🛠️ Roadmap

### Phase 1: Android (Current)
- [x] Fork wireguard-android
- [ ] Rebranding to n!port WG
- [ ] Modern UI redesign
- [ ] WARP configuration generator
- [ ] VLESS protocol integration
- [ ] Traffic statistics
- [ ] Subscription management

### Phase 2: Windows
- [ ] WinUI 3 application
- [ ] wireguard-go integration
- [ ] Shared core functionality

## 📄 License

Apache License 2.0 — see [COPYING](COPYING) for details. Bundled `wireguard-tools` remains under GPL-2.0 (see `tunnel/tools/wireguard-tools/COPYING`).

Based on [WireGuard Android](https://github.com/WireGuard/wireguard-android)

## 🙏 Credits

- WireGuard project
- Original wireguard-android contributors

---

**n!port WG** — Fast, secure, modern VPN client

