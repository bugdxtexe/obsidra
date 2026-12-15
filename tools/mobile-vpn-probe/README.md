# Obsidra VPN native probe (test helper)

Tiny native Android HTTP client used to live-verify per-app VPN capture
(`mobile_vpn` / `internal/mobilevpn`). Unlike Chrome/WebView pages, it performs
`HttpURLConnection` inside its own package UID, so per-app VPN routing actually
captures its TCP flow. It has no SDK/Gradle dependency: `build.sh` assembles
smali, packages with `aapt`, aligns and signs with the tools already in the
Obsidra image.

```sh
# in the Obsidra container (or adjust SMALI_JAR/FRAMEWORK_RES)
tools/mobile-vpn-probe/build.sh
adb install -r -t dist/obsidra-vpntest.apk
adb shell am start -n com.obsidra.vpntest/.ProbeActivity \
  --es url 'http://example.com/?obsidra_vpn_probe=1'
adb logcat -s ObsidraProbe          # probe_status=200
docker exec obsidra-obsidra-1 python3 - <<'PY'
import sqlite3
c=sqlite3.connect('file:/app/data/traffic/_index/index.sqlite?mode=ro',uri=True)
print(c.execute("SELECT ts,host,method,url,status FROM exchanges WHERE url LIKE '%obsidra_vpn_probe%'").fetchall())
PY
```

The APK targets `com.obsidra.vpntest`, is debuggable, allows cleartext HTTP
(`usesCleartextTraffic=true`) and only requests `INTERNET`. Do not commit the
generated APK.

Live findings (2026-12-16): plain HTTP arrived through the companion VPN
(`dns_metadata` + `tcp_packet`) -> BAIZ-TCP relay -> recorder proxy, was recorded
with status 200, and the probe logged `probe_status=200`. IPv6 is dropped by the
companion (`unsupported_ipv6`); Chrome/WebView and `com.android.shell` caveats are
documented in `docs/biaz-vpn-capture.md`.
