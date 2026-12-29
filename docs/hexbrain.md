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
  `17efc766bbe2ef1138c411acfcfddbc9e66cdf42` at initial install, plus the local
  cvenow compatibility patch saved at
  `/home/research/hexbrain/patches/cvenow-api-fix.patch`);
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
docker exec hexbrain node scripts/ingest.mjs cvenow-place    # refresh CVE month placement/FTS after cvenow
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
pass), and the cvenow logs (`ingest-cvenow-ids.log` for the successful ids
fallback, `ingest-cvenow-browser.log` for the earlier depth-limit attempt, and
`ingest-cvenow.log` for the first blocked attempt) while those jobs run.

Observed write-up pacing on the VPS is about 35–49 reports/minute, matching the
upstream ~50/minute design (700 ms gap plus request latency); 404s for no-longer-
public reports are recorded as attempted and skipped. A full run is therefore
several hours—roughly five to six hours for the remaining rows at this rate.

**cvenow compatibility patch:** the unmodified upstream client sent
`User-Agent: cve-import/0.1` to `https://cve.now/api/v1/cves`; CloudFront
answered that request with HTML HTTP 403 while the same endpoint answered
standard browser User-Agents with HTTP 200 JSON. The deployment therefore uses
an ordinary Chrome User-Agent for cvenow requests only (operator-approved
compatibility; every other HexBrain request keeps `hexbrain-ingest/0.1`).

After that, cve.now's anonymous API returned `401 depth_limit` once paging
passed its newest 400 results. Its documented anonymous limits are 120 list
requests/minute and at most 25 `ids=` per request; deep list paging stops at 400
results, and a free key only raises that depth to 2,000. The patch therefore
falls back to the documented `GET /api/v1/entries?ids=...` endpoint in batches
of 25 CVEs, paced at 560 ms per request (~107/minute, below the anonymous
limit). It covers the 435,686 registered CVE ids in `cve_map`; the newest 400
cve.now records (which are outside `cve_map`) were imported separately, giving
436,086 headline records in `cve_info` when complete. The batch walk records its
progress in `meta.cvenow_ids_offset`, counts missing ids, and sets `cvenow_done`
on completion. It uses no account or API key and no paid tier.

The `cvenow` batch walk completed on 2026-12-29 at 20:41:34 UTC (17,428
batches; 435,684 of 435,686 mapped CVEs read; 2 missing from cve.now; 436,086
headline records in `cve_info`). `cvenow-place` was then run at 20:42:19 UTC to
refresh month placement and `cve_info_fts`; it reported 435,683 of 435,686
mapped CVEs dated. The remaining 3 mapped CVEs have no usable publication
date, and one `cve_info` row lacks a published date. A later incremental
`cvenow` run can be followed by `cvenow-place` to refresh placement/FTS without
doing the full ids walk again.

**Completed ingestion snapshot (2026-12-29 20:42 UTC):**

- reports: 15,316 total; all 15,316 attempted; 9,913 stored `body` values;
  12,589 HTTP 200 responses (2,676 are HackerOne summary-only responses with no
  `vulnerability_information` body) and 2,727 HTTP 404/410 responses.
- CVE data: 436,086 `cve_info` rows (436,086 headlines, 436,085 with a
  published date, 1,875 KEV rows); 435,686 `cve_map` rows with 435,683 dated;
  6,373 `cves` rows; 6,370 EPSS-scored entries.
- bypass index: 31,918 passages, 1,700 bypass reports, 2,194 protection tags,
  143 links to earlier reports.
- subdomains: 144 programs, 2,375,232 names.
- logos: 344 logo files baked into the final image; all 338 programs have a
  `logo_file` reference and all 338 resolve. The `logos` command writes to
  `/app/public/logos`, which is in the image layer rather than the data
  volume: after the first container recreation 8 newly fetched files were
  missing, so they were re-fetched and copied into
  `/home/research/hexbrain/src/public/logos` before rebuilding the final
  image. HackerOne logo URLs are signed S3 links with a one-hour expiry; when
  a refresh returns 403, clear that program's `logo_url` (and `logo_file` if
  unset) and rerun `logos` to obtain a fresh signed URL, then bake the new
  files into the image before recreating the container.
- data volume size: about 442 MB.

Operational note: any non-OK response logs `stopped: HTTP ...` and the command
can still exit 0 after its summary; do not treat exit code 0 or a chain's final
marker as proof of enrichment. Verify the cvenow log and `cve_info` counts
instead. Transient 429/5xx and fetch failures are retried with backoff; a 403
stops rather than hammering the endpoint.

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

For cve.now specifically, its current agent/licensing pages state that content
first published on or after 2026-12-11 is CC BY-NC 4.0 (earlier content remains
CC BY 4.0), and that personal, research, non-commercial and internal security
use are free with credit while commercial redistribution requires a paid plan.
Keep the required cve.now attribution in any downstream display; upstream's
`THIRD_PARTY.md` predates the newer CC BY-NC terms.

For updates: pull upstream, reapply the cvenow compatibility patch
(`patches/cvenow-api-fix.patch`), rebuild `hexbrain:obsidra`, recreate the
container with the same data volume, then refresh the Obsidra MCP cache. Keep
the service unexposed; back up `/home/research/hexbrain/data/hexbrain.db`
together with the Obsidra database if this research library matters to you.
If you re-run `logos`, copy any new files from `/app/public/logos` into
`/home/research/hexbrain/src/public/logos` and rebuild the image before
recreating the container; otherwise logos written only to the container layer
are lost when the container is replaced.
Long background `docker exec` jobs die on a host reboot; resume `details`,
`cvenow`, and the final `index`/`subdomains`/`logos` passes from the data state
and check their logs for completion markers.
