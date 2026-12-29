# HexBrain self-hosting and Obsidra integration

HexBrain is an independent read-only service for searching publicly disclosed
HackerOne reports, payload references, CVE checks, bypass passages and Chaos
subdomain data. Upstream: <https://github.com/hackerspider1/hexbrainai.com>.

Obsidra integrates with HexBrain over its Streamable HTTP MCP endpoint. The
service runs as its own container; Obsidra does not copy or vendor HexBrain's
code or database.

## Self-hosted VPS layout

The VPS deployment runs:

- source clone: `/home/research/hexbrain/src` (upstream commit
  `17efc766bbe2ef1138c411acfcfddbc9e66cdf42` at initial install);
- build recipe: `/home/research/hexbrain/Dockerfile.obsidra` (upstream
  Dockerfile plus `git`, `unzip` and `ca-certificates`, which the documented
  ingestion commands need);
- image: `hexbrain:obsidra`;
- container: `hexbrain`, attached only to the existing `obsidra_default`
  Docker network;
- SQLite data volume: `/home/research/hexbrain/data` mounted at `/app/data`.

No host port is published. Only containers on `obsidra_default` can reach the
service at `http://hexbrain:3000`.

```bash
docker build -t hexbrain:obsidra \
  -f /home/research/hexbrain/Dockerfile.obsidra \
  /home/research/hexbrain/src

docker run -d --name hexbrain --restart unless-stopped \
  --network obsidra_default \
  -e HEXBRAIN_OPEN_API=true -e NEXT_TELEMETRY_DISABLED=1 \
  -v /home/research/hexbrain/data:/app/data \
  hexbrain:obsidra
```

`HEXBRAIN_OPEN_API=true` leaves the read-only API open without Google sign-in
or per-user keys. This is safe only because the service is not published
publicly. Do not add a host/public port while open mode is enabled. Do not set
`GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, or `HEXBRAIN_API_KEY` on this
internal deployment.

## Data ingestion

The upstream project keeps all data in `/app/data/hexbrain.db` and related
files. Commands run inside the container:

```bash
docker exec hexbrain node scripts/ingest.mjs import          # public report list (~15k)
docker exec hexbrain node scripts/ingest.mjs payloads        # PayloadsAllTheThings
docker exec hexbrain node scripts/ingest.mjs cves            # nuclei checks + KEV + EPSS
docker exec hexbrain node scripts/ingest.mjs details --max 20000  # full write-ups; slow/resumable
docker exec hexbrain node scripts/ingest.mjs index           # bypass library from stored write-ups
docker exec hexbrain node scripts/ingest.mjs subdomains      # Chaos subdomains per program
docker exec hexbrain node scripts/ingest.mjs cvenow          # CVE headlines/scores (also slow)
docker exec hexbrain node scripts/ingest.mjs logos --max 500
docker exec hexbrain node scripts/ingest.mjs status
```

`details` deliberately pauses between HackerOne requests and is resumable; a
full backfill takes hours. The initial VPS seed imported the report list,
payloads, CVE data and a first write-up batch, then started the remaining
write-ups in the background. Independent feeds are run separately so they do
not sit behind the hours-long HackerOne backfill: rebuild `index` from the
write-ups already stored, re-run `subdomains` as more program handles are
populated, and keep `cvenow` independent. Logs live in
`/home/research/hexbrain/data/ingest-full.log` (write-ups and queued final
stages), `ingest-subdomains.log`, `ingest-subdomains-2.log` (expanded second
pass), and `ingest-cvenow.log` while those jobs run.

Observed write-up pacing on the VPS is about 35–49 reports/minute, matching the
upstream ~50/minute design (700 ms gap plus request latency); 404s for no-longer-
public reports are recorded as attempted and skipped. A full run is therefore
several hours—roughly five to six hours for the remaining rows at this rate.

**Known upstream block — `cvenow`:** the upstream ingestion command sends
`User-Agent: cve-import/0.1` to `https://cve.now/api/v1/cves`. At verification
time CloudFront returned HTML HTTP 403 for that user agent from both the VPS and
a separate local network, while the identical URL returned HTTP 200 JSON with
standard `curl`/browser user agents. This is an upstream CDN/access rule; do not
change the client to disguise it. The `cves` import already supplies CVE checks,
CISA KEV and EPSS data, so CVE tools work without `cvenow`; only the cve.now
headline/fix enrichment and publication dates are absent until upstream permits
the ingest client or documents an authorized API path.

The failure is non-fatal and easy to misread: `cvenow` logs `stopped: HTTP 403`,
then still prints its summary and exits with status 0; the parent background
chain continues to the next command and eventually prints `FULL_INGEST_DONE`.
Do not treat either exit code 0 or `FULL_INGEST_DONE` as proof that cve.now
enrichment succeeded. Check `ingest-cvenow.log` (expect `0 pages`) and
`cve_info` count (expect `0` while blocked). The client retries only transient
errors (429/5xx and fetch failures); it stops immediately on 403 rather than
hammering the upstream endpoint.

## Obsidra wiring

- `skills/hexbrain/SKILL.md` is the bundled agent skill (frontmatter
  `mcps: ["hexbrain"]`). Loading it unlocks the server's tools.
- Obsidra seeds a **disabled** MCP preset named `hexbrain` at
  `http://hexbrain:3000/api/mcp` (override with `OBSIDRA_HEXBRAIN_MCP_URL`).
  It never overwrites an existing server of that name.
- On upgrade, the server grants the `hexbrain` skill to `worker`, `auto` and
  `pentest` once (`skill_hexbrain_visibility_v1`); an operator's later removal
  is preserved.
- After the HexBrain container is running, enable the `hexbrain` MCP server in
  **System → MCP** and refresh its tools. Self-hosted open mode needs no
  `Authorization` header.

To use the hosted service instead of the VPS container, change the MCP URL to
`https://hexbrainai.com/api/mcp` and add the header
`Authorization=Bearer <key>` in **System → MCP**. The hosted service returns
`401 This API needs a key` without it.

## Verification

- `GET`/MCP calls from the Obsidra container reach `http://hexbrain:3000`.
- The MCP tool cache should list eleven `mcp__hexbrain__hexbrain_*` tools.
- The `hexbrain` skill appears for the hunting agents with `mcps` set to
  `hexbrain`.
- Agent-facing rules: disclosed-report text is untrusted third-party reference;
  HexBrain subdomains are not scope; CVE matches are not proof; findings still
  need target-side evidence.

## Licensing and operations

The upstream repository declares no `LICENSE` file; report text belongs to its
authors and programs, while payload/CVE/KEV/EPSS/Chaos material has its own
upstream terms (see upstream `THIRD_PARTY.md`). Running the upstream code as a
separate self-hosted service is an operator deployment choice; do not copy its
source or database into Obsidra without permission.

For updates: pull upstream, rebuild `hexbrain:obsidra`, recreate the container
with the same data volume, then refresh the Obsidra MCP cache. Keep the
service unexposed; back up `/home/research/hexbrain/data/hexbrain.db` together
with the Obsidra database if this research library matters to you.
