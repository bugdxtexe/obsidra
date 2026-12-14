# Obsidra device agent (host)

Runs on the machine that owns the Android SDK/emulators (and, when configured, the
VSPhone cloud fleet / iOS simulators). Obsidra (in its container) asks it for a
device; the agent connects or boots one, waits for boot, installs the APK and
returns the adb serial. No per-task operator action.

```bash
# once per host (add to launchd/systemd to survive reboots)
OBSIDRA_DEVICE_TOKEN='<at-least-32-bytes>' \
python3 tools/device-agent/device_agent.py \
  --data-root "$PWD/data" \
  --avd mobile-mcp-pixel \
  --port 8799
```

Defaults: `--host 127.0.0.1`, `--port 8799`, `--avd mobile-mcp-pixel`,
`--boot-timeout 300`. `--data-root` is required. The token comes from
`OBSIDRA_DEVICE_TOKEN` or `--token`; the agent **refuses to start** with
a token shorter than 32 bytes. Clients authenticate with the
`X-Obsidra-Device-Token` header (compared in constant time); unauthenticated
POSTs get 401. `GET /health` without the token returns only
`{"ok": true, "service": "obsidra-device-agent"}` — the full inventory
requires the token.

Configure Obsidra with the agent URL and the same **plaintext** token (the
server sends it as `X-Obsidra-Device-Token`):

```bash
docker exec obsidra-postgres-1 psql -U obsidra -d obsidra -c \
  "INSERT INTO settings(key,value) VALUES ('mobile_device_agent_url','http://host.docker.internal:8799'),
                                          ('mobile_device_agent_token','<token>')
   ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value;"
```

**Important — the token is sealed at rest.** With a master key configured, Obsidra
encrypts `mobile_device_agent_token` in the DB as `enc:v1:...` and decrypts it
before sending the header. The value you start the agent with (`--token`) must be
the *plaintext* token you generated, never a copy of the sealed `enc:v1:...` DB
value: the agent compares the header against `--token` literally, so a sealed
`--token` makes every device/cloud call return 401 while `/health` still answers
200. If you lose the plaintext, rotate both sides together (save a new token in
Obsidra and restart the agent with it). After saving/rotating, `mobile_doctor`
reports `host_device_agent.auth_ok=false` with the mismatch reason instead of
presenting the fleet as empty.

`/ensure` body: `{"apk":"mobile/<task>.apk","package":"com.example.app","avd":"..."}` (APK paths
are relative to `--data-root`, which is the host side of Obsidra's `/app/data`). Devices are
pooled and reused; `/release {"serial":"...","shutdown":true}` kills a local emulator, and for a
cloud device closes its adb/SSH tunnel (without touching the remote VM). Without `shutdown` a
local device is kept in the pool.
