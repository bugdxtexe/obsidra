-- Obsidra PostgreSQL schema (single source of truth)
-- Idempotent: safe to re-run (IF NOT EXISTS / OR REPLACE / DROP TRIGGER IF EXISTS).

-- =====================================================================
-- 0. Common: updated_at trigger
-- =====================================================================
CREATE OR REPLACE FUNCTION set_updated_at() RETURNS trigger AS $$
BEGIN NEW.updated_at = now(); RETURN NEW; END;
$$ LANGUAGE plpgsql;

-- Safe text->inet conversion: invalid values return NULL instead of raising 22P02. assets.ip is
-- free text (the agent / asset API may store a hostname there), and a bare a.ip::inet cast lets
-- one dirty row break the whole company-ownership recomputation. Callers use try_inet(...) IS NULL
-- to find those rows and warn. pg_input_is_valid is not used because it needs PG16+, and older
-- existing databases must stay supported.
CREATE OR REPLACE FUNCTION try_inet(value text) RETURNS inet AS $$
BEGIN
    RETURN value::inet;
EXCEPTION WHEN others THEN
    RETURN NULL;
END;
$$ LANGUAGE plpgsql IMMUTABLE STRICT;

-- =====================================================================
-- A. Asset layer: companies / assets / company_scope
-- =====================================================================

CREATE TABLE IF NOT EXISTS companies (
    id         BIGSERIAL PRIMARY KEY,
    name       TEXT NOT NULL,
    nkey       TEXT NOT NULL UNIQUE,
    logo       TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_companies_nkey ON companies(nkey);
DROP TRIGGER IF EXISTS trg_companies_upd ON companies;
CREATE TRIGGER trg_companies_upd BEFORE UPDATE ON companies
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS assets (
    id              BIGSERIAL PRIMARY KEY,
    type            TEXT NOT NULL CHECK (type IN (
                        'root_domain','ip','subdomain','app','service','endpoint'
                    )),
    company_id      BIGINT REFERENCES companies(id) ON DELETE SET NULL,
    -- explicit: caller/user selected the company; scope: derived from company_scope.
    -- Existing installations are conservatively migrated as explicit so a scope
    -- rebuild can never erase a historical manual association.
    company_source  TEXT NOT NULL DEFAULT 'explicit'
                    CHECK (company_source IN ('explicit','scope')),
    task_ids        BIGINT[] NOT NULL DEFAULT '{}',
    domain          TEXT,
    root_domain     TEXT,
    ip              TEXT,
    c_segment       CIDR,
    port            INTEGER CHECK (port BETWEEN 1 AND 65535),
    icp             TEXT,
    bound_domains   TEXT[]  NOT NULL DEFAULT '{}',
    open_ports      JSONB[] NOT NULL DEFAULT '{}',
    record_type     TEXT,
    record_value    TEXT[],
    bundle_id       TEXT,
    app_name        TEXT,
    category        TEXT,
    app_description TEXT,
    app_icp         TEXT,
    url             TEXT,
    service_type    TEXT CHECK (service_type IN ('http','other')),
    service_name    TEXT,
    favicon_mmh3    TEXT,
    status_code     INTEGER,
    content_length  BIGINT,
    page_title      TEXT,
    technologies    TEXT[]  NOT NULL DEFAULT '{}',
    auth            JSONB[] NOT NULL DEFAULT '{}',
    method          TEXT,
    params          JSONB[] NOT NULL DEFAULT '{}',
    extra           JSONB   NOT NULL DEFAULT '{}',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_av2_root_domain  ON assets(domain) WHERE type = 'root_domain';
CREATE UNIQUE INDEX IF NOT EXISTS uq_av2_ip           ON assets(ip)     WHERE type = 'ip';
CREATE UNIQUE INDEX IF NOT EXISTS uq_av2_subdomain    ON assets(domain, COALESCE(record_type,'')) WHERE type = 'subdomain';
CREATE UNIQUE INDEX IF NOT EXISTS uq_av2_app_bundle   ON assets(bundle_id) WHERE type = 'app' AND bundle_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_av2_app_name     ON assets(app_name)  WHERE type = 'app' AND bundle_id IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_av2_service_http ON assets(url) WHERE type = 'service' AND service_type = 'http';
CREATE UNIQUE INDEX IF NOT EXISTS uq_av2_service_other
    ON assets(COALESCE(domain,''), COALESCE(ip,''), port, service_name) WHERE type = 'service' AND service_type = 'other';
CREATE UNIQUE INDEX IF NOT EXISTS uq_av2_endpoint     ON assets(url, method) WHERE type = 'endpoint';
CREATE INDEX IF NOT EXISTS idx_av2_company      ON assets(company_id)       WHERE company_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_av2_company_type ON assets(company_id, type) WHERE company_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_av2_task_ids     ON assets USING GIN(task_ids);
CREATE INDEX IF NOT EXISTS idx_av2_domain       ON assets(domain)      WHERE domain IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_av2_root_domain  ON assets(root_domain) WHERE root_domain IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_av2_ip           ON assets(ip)          WHERE ip IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_av2_c_segment    ON assets USING GIST(c_segment inet_ops) WHERE c_segment IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_av2_technologies ON assets USING GIN(technologies) WHERE type = 'service';
CREATE INDEX IF NOT EXISTS idx_av2_bound_domains ON assets USING GIN(bound_domains) WHERE type = 'ip';
CREATE INDEX IF NOT EXISTS idx_av2_open_ports   ON assets USING GIN(open_ports)    WHERE type = 'ip';
CREATE INDEX IF NOT EXISTS idx_av2_last_seen    ON assets(last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_av2_type_seen    ON assets(type, last_seen DESC);
ALTER TABLE assets ADD COLUMN IF NOT EXISTS company_source TEXT;
UPDATE assets SET company_source = 'explicit' WHERE company_source IS NULL;
ALTER TABLE assets ALTER COLUMN company_source SET DEFAULT 'explicit';
ALTER TABLE assets ALTER COLUMN company_source SET NOT NULL;
ALTER TABLE assets DROP CONSTRAINT IF EXISTS assets_company_source_check;
ALTER TABLE assets ADD CONSTRAINT assets_company_source_check
    CHECK (company_source IN ('explicit','scope'));
DROP TRIGGER IF EXISTS trg_av2_upd ON assets;
CREATE TRIGGER trg_av2_upd BEFORE UPDATE ON assets
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS company_scope (
    id         BIGSERIAL PRIMARY KEY,
    company_id BIGINT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    kind       TEXT NOT NULL CHECK (kind IN ('domain','ip','cidr','icp','keyword')),
    domain     TEXT,
    net        CIDR,
    value      TEXT,
    raw        TEXT NOT NULL,
    reason     TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_sv2_domain UNIQUE (company_id, domain),
    CONSTRAINT uq_sv2_net    UNIQUE (company_id, net),
    CONSTRAINT ck_company_scope_payload CHECK (
        (kind = 'domain' AND domain IS NOT NULL AND net IS NULL AND value IS NULL)
        OR (kind IN ('ip','cidr') AND domain IS NULL AND net IS NOT NULL AND value IS NULL)
        OR (kind IN ('icp','keyword') AND domain IS NULL AND net IS NULL AND value IS NOT NULL)
    )
);
-- Existing installations need the new text payload and expanded kind check.
ALTER TABLE company_scope ADD COLUMN IF NOT EXISTS value TEXT;
ALTER TABLE company_scope DROP CONSTRAINT IF EXISTS company_scope_kind_check;
ALTER TABLE company_scope ADD CONSTRAINT company_scope_kind_check
    CHECK (kind IN ('domain','ip','cidr','icp','keyword'));
ALTER TABLE company_scope DROP CONSTRAINT IF EXISTS ck_company_scope_payload;
ALTER TABLE company_scope ADD CONSTRAINT ck_company_scope_payload CHECK (
    (kind = 'domain' AND domain IS NOT NULL AND net IS NULL AND value IS NULL)
    OR (kind IN ('ip','cidr') AND domain IS NULL AND net IS NOT NULL AND value IS NULL)
    OR (kind IN ('icp','keyword') AND domain IS NULL AND net IS NULL AND value IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS idx_sv2_domain  ON company_scope(domain)   WHERE kind = 'domain';
CREATE INDEX IF NOT EXISTS idx_sv2_net     ON company_scope USING GIST(net inet_ops) WHERE kind IN ('ip','cidr');
CREATE UNIQUE INDEX IF NOT EXISTS uq_sv2_value ON company_scope(company_id, kind, value) WHERE kind IN ('icp','keyword');
CREATE INDEX IF NOT EXISTS idx_sv2_icp ON company_scope(value) WHERE kind = 'icp';
CREATE INDEX IF NOT EXISTS idx_sv2_company ON company_scope(company_id);

-- =====================================================================
-- B. Reasoning and exploration layer
-- =====================================================================
CREATE TABLE IF NOT EXISTS explorations (
    id          BIGSERIAL PRIMARY KEY,
    description TEXT,
    goal        TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'open'
                  CHECK (status IN ('open','achieved','failed')),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- cold-digest (§2.3): per-task planner round counter — bumped once each time the
-- planner wakes and processes a round. Drives the ≥R cold-node debounce (measured in
-- this exploration's own rounds, not global node ids or wall-clock).
ALTER TABLE explorations ADD COLUMN IF NOT EXISTS round_no BIGINT NOT NULL DEFAULT 0;
DROP TRIGGER IF EXISTS trg_exp_upd ON explorations;
CREATE TRIGGER trg_exp_upd BEFORE UPDATE ON explorations
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS exploration_nodes (
    id             BIGSERIAL PRIMARY KEY,
    exploration_id BIGINT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
    kind           TEXT NOT NULL,
    payload        JSONB NOT NULL DEFAULT '{}',
    priority       INT  NOT NULL DEFAULT 0,
    state          TEXT NOT NULL DEFAULT 'open',
    origin         TEXT,
    owner          TEXT,
    blocked_reason TEXT,
    delete_reason  TEXT,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at   TIMESTAMPTZ,
    -- Lease bookkeeping for kind='intent'. A worker that claims an intent heartbeats
    -- while it runs; if the process dies, heartbeat_at stops advancing and the claim is
    -- reclaimed to 'open' once it is older than the lease. Without this a crashed run
    -- leaves a phantom 'running' intent that blocks the frontier forever.
    claimed_at     TIMESTAMPTZ,
    heartbeat_at   TIMESTAMPTZ,
    -- Fencing token of the current intent claim (ARTEX P1-13 port): a fresh
    -- random token per claim. Heartbeat and settlement writes must present
    -- it; once the claim is reclaimed and re-claimed — even by a same-named
    -- worker, which the owner-name CAS cannot fence out — the previous
    -- claimer's token no longer matches and its writes are rejected.
    unclaim_token  TEXT,
    -- ev_score orders the frontier by expected value (payout x likelihood / cost) instead
    -- of an ad-hoc priority. priority stays as the planner's own tie-breaker.
    ev_score       DOUBLE PRECISION NOT NULL DEFAULT 0,
    CONSTRAINT ck_node_kind CHECK (kind IN ('begin','goal','intent','fact','finding','hint','digest')),
    CONSTRAINT ck_node_state CHECK (
        (kind='begin'   AND state IN ('open')) OR
        (kind='intent'  AND state IN ('open','running','paused','done','blocked','exhausted','stopped','deleted')) OR
        (kind='goal'    AND state IN ('open','met','abandoned')) OR
        (kind='fact'    AND state IN ('confirmed','dismissed','origin')) OR
        (kind='finding' AND state IN ('confirmed','dismissed')) OR
        (kind='hint'    AND state IN ('active','consumed')) OR
        (kind='digest'  AND state IN ('active','superseded'))
    )
);
ALTER TABLE exploration_nodes ADD COLUMN IF NOT EXISTS blocked_reason TEXT;
-- Intent soft delete: when state='deleted', delete_reason holds the reason the user entered.
ALTER TABLE exploration_nodes ADD COLUMN IF NOT EXISTS delete_reason TEXT;
-- cold-digest (§2.3/§5.3): content_version bumps on any change that could alter a
-- digest body (summary/state/confidence); cold_since_round stamps the planner round
-- a node most recently went from "has a live downstream branch" to none (NULL = hot).
ALTER TABLE exploration_nodes ADD COLUMN IF NOT EXISTS content_version  INT    NOT NULL DEFAULT 0;
ALTER TABLE exploration_nodes ADD COLUMN IF NOT EXISTS cold_since_round BIGINT;
-- ck_node_kind: existing installs predate the 'digest' kind — recreate to allow it.
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid='exploration_nodes'::regclass
          AND conname='ck_node_kind'
          AND pg_get_constraintdef(oid) NOT LIKE '%digest%'
    ) THEN
        ALTER TABLE exploration_nodes DROP CONSTRAINT ck_node_kind;
        ALTER TABLE exploration_nodes ADD CONSTRAINT ck_node_kind
            CHECK (kind IN ('begin','goal','intent','fact','finding','hint','digest'));
    END IF;
END $$;
-- ck_node_state: recreate when it lacks the 'paused' (older), 'superseded' (digest rev),
-- or 'deleted' (intent soft-delete rev) branches.
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid='exploration_nodes'::regclass
          AND conname='ck_node_state'
          AND (pg_get_constraintdef(oid) NOT LIKE '%paused%'
               OR pg_get_constraintdef(oid) NOT LIKE '%superseded%'
               OR pg_get_constraintdef(oid) NOT LIKE '%deleted%')
    ) THEN
        ALTER TABLE exploration_nodes DROP CONSTRAINT ck_node_state;
        ALTER TABLE exploration_nodes ADD CONSTRAINT ck_node_state CHECK (
            (kind='begin'   AND state IN ('open')) OR
            (kind='intent'  AND state IN ('open','running','paused','done','blocked','exhausted','stopped','deleted')) OR
            (kind='goal'    AND state IN ('open','met','abandoned')) OR
            (kind='fact'    AND state IN ('confirmed','dismissed','origin')) OR
            (kind='finding' AND state IN ('confirmed','dismissed')) OR
            (kind='hint'    AND state IN ('active','consumed')) OR
            (kind='digest'  AND state IN ('active','superseded'))
        );
    END IF;
END $$;
CREATE INDEX IF NOT EXISTS idx_expnodes_part     ON exploration_nodes(exploration_id, kind);
CREATE INDEX IF NOT EXISTS idx_expnodes_frontier ON exploration_nodes(exploration_id, priority DESC)
    WHERE kind='intent' AND state='open';
DROP TRIGGER IF EXISTS trg_expnodes_upd ON exploration_nodes;
CREATE TRIGGER trg_expnodes_upd BEFORE UPDATE ON exploration_nodes
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS exploration_edges (
    exploration_id BIGINT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
    src_id         BIGINT NOT NULL REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    dst_id         BIGINT NOT NULL REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    rel            TEXT NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (exploration_id, src_id, rel, dst_id),
    CONSTRAINT ck_edge_noself CHECK (src_id <> dst_id),
    CONSTRAINT ck_edge_rel CHECK (rel IN ('spawns','derived_from','yields','proves','covers'))
);
CREATE INDEX IF NOT EXISTS idx_expedges_src ON exploration_edges(src_id, rel);
CREATE INDEX IF NOT EXISTS idx_expedges_dst ON exploration_edges(dst_id, rel);
-- cold-digest (§1): the 'covers' relation (digest→member) postdates shipped installs,
-- whose rel CHECK is an inline auto-named constraint. Find and recreate it as ck_edge_rel.
DO $$
DECLARE cname text;
BEGIN
    SELECT conname INTO cname FROM pg_constraint
     WHERE conrelid='exploration_edges'::regclass AND contype='c'
       AND pg_get_constraintdef(oid) LIKE '%rel%'
       AND pg_get_constraintdef(oid) NOT LIKE '%covers%';
    IF cname IS NOT NULL THEN
        EXECUTE 'ALTER TABLE exploration_edges DROP CONSTRAINT '||quote_ident(cname);
        ALTER TABLE exploration_edges ADD CONSTRAINT ck_edge_rel
            CHECK (rel IN ('spawns','derived_from','yields','proves','covers'));
    END IF;
END $$;

CREATE TABLE IF NOT EXISTS exploration_anchors (
    node_id   BIGINT NOT NULL REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    asset_id  BIGINT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    PRIMARY KEY (node_id, asset_id)
);
CREATE INDEX IF NOT EXISTS idx_anchor_asset ON exploration_anchors(asset_id);

-- task_constraints: operator-authored operation constraints (allow/deny) for a task.
-- Extracted by the goals decomposer at round 0 (from goal/description), editable at
-- runtime by the main agent + the overview "constraint management". Injected into the planner/worker system
-- prompt each round (config-gated) to keep exploration within the operator's boundary.
CREATE TABLE IF NOT EXISTS task_constraints (
    id             BIGSERIAL PRIMARY KEY,
    exploration_id BIGINT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
    kind           TEXT NOT NULL CHECK (kind IN ('allow','deny')),
    text           TEXT NOT NULL,
    origin         TEXT,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_task_constraints_exp ON task_constraints(exploration_id);

CREATE TABLE IF NOT EXISTS activity (
    id                 BIGSERIAL PRIMARY KEY,
    exploration_id     BIGINT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
    node_id            BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    worker             TEXT,
    kind               TEXT,
    tool               TEXT,
    tool_use_id        TEXT,
    is_error           BOOLEAN NOT NULL DEFAULT false,
    summary            TEXT,
    detail             TEXT,
    metadata           JSONB NOT NULL DEFAULT '{}',
    input_tokens       INTEGER,
    output_tokens      INTEGER,
    cache_read_tokens  INTEGER,
    cache_write_tokens INTEGER,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE activity ADD COLUMN IF NOT EXISTS metadata JSONB NOT NULL DEFAULT '{}';
-- main_seg segments the main-agent session into resettable conversations: a new
-- main session bumps the segment so its transcript + activity start clean while the
-- task's graph/assets/goal are untouched. NULL == legacy rows == segment 0 (the
-- original session). Only worker='mainagent' rows carry it.
ALTER TABLE activity ADD COLUMN IF NOT EXISTS main_seg INTEGER;
CREATE INDEX IF NOT EXISTS idx_act_node  ON activity(exploration_id, node_id, id);
CREATE INDEX IF NOT EXISTS idx_act_since ON activity(exploration_id, id);
CREATE INDEX IF NOT EXISTS idx_act_tool_call ON activity(exploration_id, tool_use_id, id)
  WHERE kind IN ('tool_use', 'tool_result');
-- Main/Plan history pages filter by worker (both carry NULL node_id, so idx_act_node
-- can't distinguish them); this covers reverse pagination of those sessions.
CREATE INDEX IF NOT EXISTS idx_act_worker ON activity(exploration_id, worker, id);
-- Main-session pages filter by segment on top of worker='mainagent'; this partial
-- index covers reverse pagination within one segment.
CREATE INDEX IF NOT EXISTS idx_act_main_seg ON activity(exploration_id, main_seg, id)
    WHERE worker='mainagent';
-- Task-list polls aggregate result usage and find the latest event repeatedly.
-- Cover the token columns for index-only aggregation and the timestamp order for
-- per-exploration latest-activity lookups.
CREATE INDEX IF NOT EXISTS idx_act_result_usage ON activity(exploration_id)
    INCLUDE (input_tokens, output_tokens, cache_read_tokens, cache_write_tokens)
    WHERE kind='result';
CREATE INDEX IF NOT EXISTS idx_act_latest ON activity(exploration_id, created_at DESC);

-- main_sessions records the resettable main-agent conversation segments of a task.
-- Segment 0 (the original session) is implicit and never stored; this table holds
-- only the extra segments created by "new conversation" (seq >= 1). The current segment is
-- MAX(seq) or 0. Each segment gets its own transcript file + activity slice; the
-- task's exploration graph/assets/goal are shared and never reset.
CREATE TABLE IF NOT EXISTS main_sessions (
    exploration_id BIGINT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
    seq            INTEGER NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (exploration_id, seq)
);

-- =====================================================================
-- C. LLM profiles
-- =====================================================================
CREATE TABLE IF NOT EXISTS settings (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS llm_profiles (
    id               BIGSERIAL PRIMARY KEY,
    name             TEXT NOT NULL UNIQUE,
    format           TEXT NOT NULL CHECK (format IN ('openai','anthropic','openai-responses')),
    base_url         TEXT,
    proxy            TEXT,
    model            TEXT NOT NULL,
    api_key          TEXT,
    api_key_hint     TEXT,
    rate_per_second  DOUBLE PRECISION NOT NULL DEFAULT 0,
    rate_per_minute  DOUBLE PRECISION NOT NULL DEFAULT 0,
    context_window_k INTEGER NOT NULL DEFAULT 0,
    -- Thinking parameters are split into two independent fields: thinking_type = the thinking switch
    -- (''/disabled/enabled), reasoning_effort = the thinking strength (''/low/medium/high/xhigh/max), decoupled from each other.
    reasoning_effort TEXT NOT NULL DEFAULT '',
    thinking_type    TEXT NOT NULL DEFAULT '',
    is_default       BOOLEAN NOT NULL DEFAULT false,
    -- Polling (failover) parameters, see docs/llm-polling-design.md:
    --   priority     chain position; higher is picked first. The active profile (is_default) always sits at the
    --                head of the chain, regardless of this value.
    --   pool_exclude true = not a failover target (agents/tasks can still bind it explicitly).
    priority         INTEGER NOT NULL DEFAULT 0,
    pool_exclude     BOOLEAN NOT NULL DEFAULT false,
    -- streaming=true (default) streams over SSE; false means genuinely non-streaming (stream:false, one-shot JSON).
    streaming        BOOLEAN NOT NULL DEFAULT true,
    -- Output cap per reply, in tokens. 0 = omit the field and let the server default decide, keeping
    -- existing behavior. Distinct from context_window_k (the model's total capacity, used locally only for the
    -- compaction threshold): this value is sent with the request.
    max_tokens       INTEGER NOT NULL DEFAULT 0,
    -- Which request field name carries the output cap; only applies to format='openai':
    --   ''                      = max_tokens (default, works with most gateways)
    --   'max_completion_tokens' = the newer field; OpenAI reasoning models (o series / GPT-5) only accept it,
    --                             sending max_tokens is rejected with unsupported_parameter.
    -- anthropic (max_tokens required) and openai-responses (max_output_tokens) bring their own field names and
    -- ignore this value.
    max_tokens_field TEXT NOT NULL DEFAULT '',
    -- Explicit context-compaction trigger in tokens. 0 = automatic (derived from context_window_k);
    -- >0 = AutoCompact fires at this count and MicroCompact never waits past it. Must not exceed the
    -- resolved context window.
    compaction_threshold_tokens INTEGER NOT NULL DEFAULT 0,
    -- Custom session header: when non-empty, every request carries an HTTP header with this name whose value
    -- is the current run's session id (chat conversation / worker intent). For gateways that do prompt caching or
    -- sticky routing off a session-id header. '' = do not send.
    session_header_key TEXT NOT NULL DEFAULT '',
    -- Session-affinity intent (ported from ARTEX llmpolicy): how the session
    -- header / prompt_cache_key / session recovery are resolved per endpoint.
    -- session_header_mode: auto = endpoint table by host+format (custom key wins
    -- when set, see the backfill below); custom = always send session_header_key;
    -- off = never send a session header. prompt_cache_key_mode: auto = send
    -- prompt_cache_key only on endpoints whose table entry confirms it;
    -- session = always (openai formats only); off = never.
    session_header_mode   TEXT NOT NULL DEFAULT 'auto'
        CHECK (session_header_mode IN ('auto','custom','off')),
    session_recovery_mode TEXT NOT NULL DEFAULT 'off'
        CHECK (session_recovery_mode IN ('auto','off')),
    prompt_cache_key_mode TEXT NOT NULL DEFAULT 'auto'
        CHECK (prompt_cache_key_mode IN ('auto','session','off')),
    -- Retry overrides: attempts 0 = use the global default / -1 = off / >0 = that value; interval 0 = use the
    -- default exponential backoff / >0 = fixed milliseconds.
    -- The three groups cover connect retry, empty-response retry, and same-provider safe-window retry; see the
    -- ALTER notes below.
    retry_connect_attempts    INTEGER NOT NULL DEFAULT 0,
    retry_connect_interval_ms INTEGER NOT NULL DEFAULT 0,
    retry_empty_attempts      INTEGER NOT NULL DEFAULT 0,
    retry_empty_interval_ms   INTEGER NOT NULL DEFAULT 0,
    retry_stream_attempts     INTEGER NOT NULL DEFAULT 0,
    retry_stream_interval_ms  INTEGER NOT NULL DEFAULT 0,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_llm_one_default ON llm_profiles(is_default) WHERE is_default;
DROP TRIGGER IF EXISTS trg_llm_upd ON llm_profiles;
CREATE TRIGGER trg_llm_upd BEFORE UPDATE ON llm_profiles
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
-- Polling priority / exclude flag; backfills older databases. Default 0 / false = every profile takes part in polling.
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS priority     INTEGER NOT NULL DEFAULT 0;
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS pool_exclude BOOLEAN NOT NULL DEFAULT false;
-- Streaming switch; backfills older databases. Default true = keep the existing streaming behavior, so old configs upgrade transparently.
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS streaming    BOOLEAN NOT NULL DEFAULT true;
-- Relax the format constraint to allow openai-responses (the OpenAI Responses API); backfills older databases.
-- Runs on every start and is idempotent: drop the old CHECK, then create the new three-value CHECK.
ALTER TABLE llm_profiles DROP CONSTRAINT IF EXISTS llm_profiles_format_check;
ALTER TABLE llm_profiles ADD  CONSTRAINT llm_profiles_format_check
    CHECK (format IN ('openai','anthropic','openai-responses'));

-- Output cap and the field name carrying it; backfills older databases. Default 0 / '' = send no cap and keep
-- the max_tokens field name, so old configs behave exactly as before.
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS max_tokens       INTEGER NOT NULL DEFAULT 0;
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS max_tokens_field TEXT    NOT NULL DEFAULT '';
-- Same as format: drop then create, so every start is idempotent.
ALTER TABLE llm_profiles DROP CONSTRAINT IF EXISTS llm_profiles_max_tokens_field_check;
ALTER TABLE llm_profiles ADD  CONSTRAINT llm_profiles_max_tokens_field_check
    CHECK (max_tokens_field IN ('','max_completion_tokens'));
ALTER TABLE llm_profiles DROP CONSTRAINT IF EXISTS llm_profiles_max_tokens_check;
ALTER TABLE llm_profiles ADD  CONSTRAINT llm_profiles_max_tokens_check
    CHECK (max_tokens >= 0);
-- Per-profile explicit compaction trigger (tokens); backfills older databases. 0 = automatic thresholds.
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS compaction_threshold_tokens INTEGER NOT NULL DEFAULT 0;
ALTER TABLE llm_profiles DROP CONSTRAINT IF EXISTS llm_profiles_compaction_threshold_check;
ALTER TABLE llm_profiles ADD  CONSTRAINT llm_profiles_compaction_threshold_check
    CHECK (compaction_threshold_tokens >= 0);
-- Custom session header name; backfills older databases. Default '' = do not send, old configs unchanged.
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS session_header_key TEXT NOT NULL DEFAULT '';

-- Session-affinity modes (ARTEX llmpolicy port, schema v53); backfills older databases.
-- An existing custom session_header_key keeps winning ('custom'); profiles without
-- one default to 'auto' so the endpoint table can supply a header only on hosts
-- that document one (unknown hosts still send nothing).
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS session_header_mode TEXT
    CHECK (session_header_mode IN ('auto','custom','off'));
UPDATE llm_profiles SET session_header_mode=CASE WHEN btrim(session_header_key)='' THEN 'auto' ELSE 'custom' END
    WHERE session_header_mode IS NULL;
ALTER TABLE llm_profiles ALTER COLUMN session_header_mode SET DEFAULT 'auto';
ALTER TABLE llm_profiles ALTER COLUMN session_header_mode SET NOT NULL;
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS session_recovery_mode TEXT NOT NULL DEFAULT 'off'
    CHECK (session_recovery_mode IN ('auto','off'));
ALTER TABLE llm_profiles ALTER COLUMN session_recovery_mode SET DEFAULT 'off';
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS prompt_cache_key_mode TEXT NOT NULL DEFAULT 'auto'
    CHECK (prompt_cache_key_mode IN ('auto','session','off'));
ALTER TABLE llm_profiles ALTER COLUMN prompt_cache_key_mode SET DEFAULT 'auto';

-- Per-profile retry overrides (see docs/llm-retry-design.md). Each of the three groups is a pair of
-- "attempts + fixed interval" with the same semantics: attempts 0 = keep the global default, -1 = disable
-- retries for that layer, >0 = use that value; interval 0 = keep that layer's default exponential backoff,
-- >0 = use this fixed number of milliseconds. Everything defaults to 0, so existing databases and configs
-- behave unchanged.
--   connect = connect retry (SDK doStream: connection reset / timeout / 429 / 5xx, before the stream starts)
--   empty   = empty-response retry (SDK: completed with no content block at all, openai format only)
--   stream  = same-provider safe-window retry (this project's task_llm: replay of a broken stream before
--             output was delivered)
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS retry_connect_attempts    INTEGER NOT NULL DEFAULT 0;
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS retry_connect_interval_ms INTEGER NOT NULL DEFAULT 0;
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS retry_empty_attempts      INTEGER NOT NULL DEFAULT 0;
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS retry_empty_interval_ms   INTEGER NOT NULL DEFAULT 0;
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS retry_stream_attempts     INTEGER NOT NULL DEFAULT 0;
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS retry_stream_interval_ms  INTEGER NOT NULL DEFAULT 0;
-- Same as format: drop then create, so every start is idempotent. The attempts floor is -1 (off); the interval cannot be negative.
ALTER TABLE llm_profiles DROP CONSTRAINT IF EXISTS llm_profiles_retry_check;
ALTER TABLE llm_profiles ADD  CONSTRAINT llm_profiles_retry_check CHECK (
    retry_connect_attempts >= -1 AND retry_empty_attempts >= -1 AND retry_stream_attempts >= -1
    AND retry_connect_interval_ms >= 0 AND retry_empty_interval_ms >= 0 AND retry_stream_interval_ms >= 0);

-- The thinking switch field thinking_type, split in one pass out of the old single reasoning_effort semantics.
-- schema.sql runs on every start, so the migration must run only once: backfill only while the column does
-- not exist yet, otherwise every start would overwrite whatever combination the user set later. Old
-- reasoning_effort semantics:
--   'off'                    -> explicit off        -> thinking_type='disabled', strength cleared
--   'low/medium/high/max'    -> on + strength       -> thinking_type='enabled', strength kept
--   ''                       -> do not send         -> both empty (default)
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_name = 'llm_profiles' AND column_name = 'thinking_type'
    ) THEN
        ALTER TABLE llm_profiles ADD COLUMN thinking_type TEXT NOT NULL DEFAULT '';
        UPDATE llm_profiles SET thinking_type = 'enabled'
            WHERE reasoning_effort IN ('low','medium','high','max');
        UPDATE llm_profiles SET thinking_type = 'disabled', reasoning_effort = ''
            WHERE reasoning_effort = 'off';
    END IF;
END $$;

-- LLM polling circuit-breaker state: a profile that keeps failing (insufficient balance / invalid key /
-- rate limiting) enters cooldown, and polling skips it while it cools down. In-memory state is authoritative;
-- persisting here only keeps the cooldown window across restarts — loading takes only rows still pending
-- (open_until > now), and expired ones return to "normal" and wait for the next call to probe half-open.
CREATE TABLE IF NOT EXISTS llm_profile_health (
    profile_id  BIGINT PRIMARY KEY REFERENCES llm_profiles(id) ON DELETE CASCADE,
    fails       INTEGER NOT NULL DEFAULT 0,  -- consecutive failures right now (reset to 0 on success)
    trips       INTEGER NOT NULL DEFAULT 0,  -- total trips, used to back off the cooldown exponentially
    open_until  TIMESTAMPTZ,                 -- cooldown deadline; NULL/expired = breaker closed
    last_error  TEXT NOT NULL DEFAULT '',
    last_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- =====================================================================
-- D. Task layer
-- =====================================================================
-- Global task categories are intentionally independent from task templates.
-- Deleting a category only moves its tasks back to the uncategorized bucket.
CREATE TABLE IF NOT EXISTS task_categories (
    id         BIGSERIAL PRIMARY KEY,
    name       TEXT NOT NULL,
    nkey       TEXT NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_task_categories_name ON task_categories(name, id);
DROP TRIGGER IF EXISTS trg_task_categories_upd ON task_categories;
CREATE TRIGGER trg_task_categories_upd BEFORE UPDATE ON task_categories
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS tasks (
    id             BIGSERIAL PRIMARY KEY,
    name           TEXT NOT NULL DEFAULT '',
    category_id    BIGINT REFERENCES task_categories(id) ON DELETE SET NULL,
    description    TEXT NOT NULL,
    goal           TEXT NOT NULL,
    exploration_id BIGINT NOT NULL UNIQUE
                     REFERENCES explorations(id) ON DELETE RESTRICT,
    status         TEXT NOT NULL DEFAULT 'created'
                     CHECK (status IN ('created','running','paused','done','failed','timeout')),
    paused         BOOLEAN NOT NULL DEFAULT false,
    queued         BOOLEAN NOT NULL DEFAULT false,
    queued_at      TIMESTAMPTZ,
    queue_mode     TEXT NOT NULL DEFAULT '',
    llm_profile_id BIGINT REFERENCES llm_profiles(id) ON DELETE SET NULL,
    active_llm_profile_id BIGINT REFERENCES llm_profiles(id) ON DELETE SET NULL,
    llm_chain_revision BIGINT NOT NULL DEFAULT 0,
    company_id     BIGINT REFERENCES companies(id) ON DELETE SET NULL,
    parent_ref     TEXT,
    timeout_seconds INTEGER NOT NULL DEFAULT 0,
    plan_heartbeat_seconds INTEGER NOT NULL DEFAULT 300,
    coverage_enabled BOOLEAN NOT NULL DEFAULT true,
    account_identity TEXT NOT NULL DEFAULT 'default'
                     CHECK (account_identity IN ('default','researcher_alias')),
    researcher_alias_family TEXT NOT NULL DEFAULT '',
    pinned_at      TIMESTAMPTZ,
    first_run_at   TIMESTAMPTZ,
    deadline_at    TIMESTAMPTZ,
    archived_at    TIMESTAMPTZ,
    deleted_at     TIMESTAMPTZ,
    completed_at   TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_tasks_alive  ON tasks(created_at DESC) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks(status)          WHERE deleted_at IS NULL;
DROP TRIGGER IF EXISTS trg_tasks_upd ON tasks;
CREATE TRIGGER trg_tasks_upd BEFORE UPDATE ON tasks
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
-- Planner heartbeat trigger interval (seconds); backfills older databases. Default 300s (5min). See docs/planner-trigger-impl-plan.md
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS plan_heartbeat_seconds INTEGER NOT NULL DEFAULT 300;
-- Concurrency-cap suspended state; backfills older databases. true = queued because of the concurrency cap, starts automatically when a slot frees up.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS queued BOOLEAN NOT NULL DEFAULT false;
-- Run duration is active time, not wall clock: active_seconds accumulates finished
-- running spans, active_since marks the start of the current one, and paused_at
-- records when the task stopped working (see SetPaused / SetStatus).
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS paused_at TIMESTAMPTZ;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS active_seconds DOUBLE PRECISION NOT NULL DEFAULT 0;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS active_since TIMESTAMPTZ;
-- Test-account identity mode fixed at task creation (see account/identity.go): 'default'
-- keeps the disposable mail.tm provider, 'researcher_alias' opts this task into the
-- researcher's platform alias for a program that explicitly requires it. The enum is
-- validated at the API boundary; this ALTER stays constraint-free for upgraded databases.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS account_identity TEXT NOT NULL DEFAULT 'default';
-- Which alias family an opted-in task uses: '' = hackerone (the default that predates
-- families), 'bugcrowd' = the forward-bot relay. Validated in Go, no CHECK, so upgraded
-- databases and fresh ones agree.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS researcher_alias_family TEXT NOT NULL DEFAULT '';
-- Asset-coverage feature switch; backfills older databases. true (default) = compute and show test coverage,
-- accumulate the tested scope automatically, and expose add_task_scope/list_untested_assets to agents; false = all of it off
-- (see task_scope.go). Existing tasks default to true, keeping prior behavior; company links
-- (task_scope kind=company) ignore this switch.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS coverage_enabled BOOLEAN NOT NULL DEFAULT true;
-- queued_at makes admission FIFO reflect the actual enqueue order rather than the
-- task creation order. queue_mode distinguishes first bootstrap from resuming an
-- exploration that already owns goals/history.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS queued_at TIMESTAMPTZ;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS queue_mode TEXT NOT NULL DEFAULT '';
-- Optional task name; backfills older databases. Empty string = unnamed, and the UI falls back to the description.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS name TEXT NOT NULL DEFAULT '';
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS category_id BIGINT REFERENCES task_categories(id) ON DELETE SET NULL;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS pinned_at TIMESTAMPTZ;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS active_llm_profile_id BIGINT REFERENCES llm_profiles(id) ON DELETE SET NULL;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS llm_chain_revision BIGINT NOT NULL DEFAULT 0;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS archived_at TIMESTAMPTZ;
CREATE INDEX IF NOT EXISTS idx_tasks_category ON tasks(category_id, created_at DESC)
    WHERE deleted_at IS NULL AND category_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_tasks_pinned ON tasks(pinned_at DESC)
    WHERE deleted_at IS NULL AND pinned_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_tasks_archived ON tasks(archived_at DESC)
    WHERE archived_at IS NOT NULL;

-- Cold task archives retain only compact metadata in PostgreSQL. The complete
-- task payload lives in a versioned .tar.zst package under data/archives/tasks.
-- task_id stays unique so an operation can be retried safely after a restart.
CREATE TABLE IF NOT EXISTS task_archives (
    id                         BIGSERIAL PRIMARY KEY,
    task_id                    BIGINT NOT NULL UNIQUE REFERENCES tasks(id) ON DELETE CASCADE,
    state                      TEXT NOT NULL DEFAULT 'archive_queued' CHECK (state IN (
                                   'archive_queued','archiving','archive_failed','ready',
                                   'restore_queued','restoring','restore_failed',
                                   'delete_queued','deleting','delete_failed'
                               )),
    phase                      TEXT NOT NULL DEFAULT 'queued',
    progress                   INTEGER NOT NULL DEFAULT 0 CHECK (progress BETWEEN 0 AND 100),
    error                      TEXT NOT NULL DEFAULT '',
    warnings                   JSONB NOT NULL DEFAULT '[]',
    format_version             INTEGER NOT NULL DEFAULT 2,
    archive_path               TEXT NOT NULL DEFAULT '',
    sha256                     TEXT NOT NULL DEFAULT '',
    original_size              BIGINT NOT NULL DEFAULT 0,
    compressed_size            BIGINT NOT NULL DEFAULT 0,
    task_name                  TEXT NOT NULL DEFAULT '',
    task_description           TEXT NOT NULL DEFAULT '',
    task_goal                  TEXT NOT NULL DEFAULT '',
    original_status            TEXT NOT NULL DEFAULT '',
    category_id_snapshot       BIGINT,
    category_name_snapshot     TEXT NOT NULL DEFAULT '',
    source_task_ids            BIGINT[] NOT NULL DEFAULT '{}',
    remaining_timeout_seconds  BIGINT NOT NULL DEFAULT 0,
    data_counts                JSONB NOT NULL DEFAULT '{}',
    aggregate_stats            JSONB NOT NULL DEFAULT '{}',
    archived_at                TIMESTAMPTZ,
    requested_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at                 TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                 TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE task_archives ALTER COLUMN format_version SET DEFAULT 2;
CREATE INDEX IF NOT EXISTS idx_task_archives_state ON task_archives(state, requested_at, id);
CREATE INDEX IF NOT EXISTS idx_task_archives_archived ON task_archives(archived_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_task_archives_sources ON task_archives USING GIN(source_task_ids);
DROP TRIGGER IF EXISTS trg_task_archives_upd ON task_archives;
CREATE TRIGGER trg_task_archives_upd BEFORE UPDATE ON task_archives
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS recon_source_runs (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT REFERENCES tasks(id) ON DELETE CASCADE,
    source      TEXT NOT NULL,
    target      TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'running',
    cursor      JSONB NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(cursor) = 'object'),
    counts      JSONB NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(counts) = 'object'),
    last_error  TEXT NOT NULL DEFAULT '',
    started_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- A run is claimed by exactly one process at a time, modeled on notification delivery:
-- lease_until doubles as "lease expiry" and is the self-healing landing spot, because a
-- row left behind by a crashed process becomes claimable once its lease expires. A row
-- with an empty owner is unclaimed.
ALTER TABLE recon_source_runs ADD COLUMN IF NOT EXISTS lease_owner TEXT NOT NULL DEFAULT '';
ALTER TABLE recon_source_runs ADD COLUMN IF NOT EXISTS lease_until TIMESTAMPTZ;
CREATE UNIQUE INDEX IF NOT EXISTS uq_recon_source_runs_active
    ON recon_source_runs(COALESCE(task_id, 0), source, target) WHERE finished_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_recon_source_runs_task
    ON recon_source_runs(task_id, id DESC) WHERE task_id IS NOT NULL;
DROP TRIGGER IF EXISTS trg_recon_source_runs_upd ON recon_source_runs;
CREATE TRIGGER trg_recon_source_runs_upd BEFORE UPDATE ON recon_source_runs
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- Exact JSONB evidence objects are retained once. seen_count is their cardinality,
-- so replaying retained evidence is idempotent while a new source or alias is reconfirmation.
CREATE OR REPLACE FUNCTION recon_merge_source_evidence(existing_sources JSONB, incoming_sources JSONB)
RETURNS JSONB AS $$
WITH combined AS (
    SELECT ordinality AS position, value AS source
    FROM jsonb_array_elements(COALESCE(existing_sources, '[]'::jsonb)) WITH ORDINALITY
    UNION ALL
    SELECT ordinality + jsonb_array_length(COALESCE(existing_sources, '[]'::jsonb)), value
    FROM jsonb_array_elements(COALESCE(incoming_sources, '[]'::jsonb)) WITH ORDINALITY
), deduplicated AS (
    SELECT source, MIN(position) AS position
    FROM combined GROUP BY source
), bounded AS (
    -- Keep only the newest evidence entries. Every capture of the same URL is a
    -- distinct evidence object (its timestamp and digest differ), so without a bound
    -- a popular host grows this array without limit: the review measured 5,000
    -- objects for one URL and 77 s for the run, because merging re-aggregates the
    -- whole array on every upsert. The newest entries are the ones worth keeping.
    SELECT source, position FROM deduplicated ORDER BY position DESC LIMIT 32
)
SELECT COALESCE(jsonb_agg(source ORDER BY position), '[]'::jsonb)
FROM bounded;
$$ LANGUAGE sql IMMUTABLE;

CREATE TABLE IF NOT EXISTS recon_observations (
    id                BIGSERIAL PRIMARY KEY,
    task_id           BIGINT REFERENCES tasks(id) ON DELETE CASCADE,
    kind              TEXT NOT NULL,
    canonical         TEXT NOT NULL,
    method            TEXT NOT NULL DEFAULT '',
    attributes        JSONB NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(attributes) = 'object'),
    sources           JSONB NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(sources) = 'array'),
    first_seen        TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen         TIMESTAMPTZ NOT NULL DEFAULT now(),
    seen_count        BIGINT NOT NULL DEFAULT 1 CHECK (seen_count > 0),
    promoted_asset_id BIGINT REFERENCES assets(id) ON DELETE SET NULL,
    CONSTRAINT ck_recon_observation_timestamps CHECK (last_seen >= first_seen)
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_recon_observations_identity
    ON recon_observations(COALESCE(task_id, 0), kind, canonical, COALESCE(method, ''));
CREATE INDEX IF NOT EXISTS idx_recon_observations_task_kind
    ON recon_observations(task_id, kind, id) WHERE task_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_recon_observations_promoted_asset
    ON recon_observations(promoted_asset_id) WHERE promoted_asset_id IS NOT NULL;

-- Captured JavaScript file identity. The raw body lives in protected storage
-- (data/protected/tasks/<taskID>/js/, 0700/0600); this row persists only the
-- pointer, size, content hash and representative capture metadata, never body
-- content. Duplicate captures of the same body collapse onto one row per task.
CREATE TABLE IF NOT EXISTS js_files (
    id           BIGSERIAL PRIMARY KEY,
    task_id      BIGINT REFERENCES tasks(id) ON DELETE CASCADE,
    url          TEXT NOT NULL,
    content_type TEXT NOT NULL DEFAULT '',
    sha256       TEXT NOT NULL,
    path         TEXT NOT NULL DEFAULT '',
    bytes        BIGINT NOT NULL DEFAULT 0 CHECK (bytes >= 0),
    status       INTEGER NOT NULL DEFAULT 0,
    metadata     JSONB NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(metadata) = 'object'),
    -- Every URL this body was captured from. One body is often served under many
    -- names (cache-busted copies, legacy paths, per-locale bundles); keeping only the
    -- first or last URL loses the fact that they are the same code, which is exactly
    -- what alias analysis needs.
    urls         JSONB NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(urls) = 'array'),
    captured_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT ck_js_files_sha256 CHECK (sha256 ~ '^[0-9a-f]{64}$')
);
-- Global (task_id NULL) and task-scoped bodies of the same hash stay distinct.
CREATE UNIQUE INDEX IF NOT EXISTS uq_js_files_task_sha
    ON js_files(COALESCE(task_id, 0), sha256);
CREATE INDEX IF NOT EXISTS idx_js_files_task
    ON js_files(task_id, id) WHERE task_id IS NOT NULL;
-- Existing databases created before alias tracking lack this column; CREATE TABLE
-- IF NOT EXISTS never alters them.
ALTER TABLE js_files ADD COLUMN IF NOT EXISTS urls JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE js_files ALTER COLUMN urls SET DEFAULT '[]'::jsonb;
UPDATE js_files SET urls=jsonb_build_array(url) WHERE urls='[]'::jsonb AND url<>'';
DROP TRIGGER IF EXISTS trg_js_files_upd ON js_files;
CREATE TRIGGER trg_js_files_upd BEFORE UPDATE ON js_files
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- Deterministic per-analyzer results for one captured file. One row per
-- (file_id, analyzer, version); reprocessing the same key updates in place.
-- status is an honest terminal claim: pending while a run holds the record,
-- analyzed for full coverage, degraded for partial coverage, failed when a
-- file-level failure prevented coverage.
CREATE TABLE IF NOT EXISTS js_analysis_records (
    id              BIGSERIAL PRIMARY KEY,
    file_id         BIGINT NOT NULL REFERENCES js_files(id) ON DELETE CASCADE,
    analyzer        TEXT NOT NULL,
    version         TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL DEFAULT 'pending',
    candidates      JSONB NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(candidates) = 'array'),
    chunks          JSONB NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(chunks) = 'array'),
    secret_findings JSONB NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(secret_findings) = 'array'),
    sinks           JSONB NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(sinks) = 'array'),
    warnings        JSONB NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(warnings) = 'array'),
    counts          JSONB NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(counts) = 'object'),
    metadata        JSONB NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(metadata) = 'object'),
    error           TEXT NOT NULL DEFAULT '',
    started_at      TIMESTAMPTZ,
    finished_at     TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_js_analysis_records_key UNIQUE (file_id, analyzer, version),
    CONSTRAINT ck_js_analysis_records_status CHECK (status IN ('pending','analyzed','degraded','failed'))
);
CREATE INDEX IF NOT EXISTS idx_js_analysis_records_file ON js_analysis_records(file_id, id);
DROP TRIGGER IF EXISTS trg_js_analysis_records_upd ON js_analysis_records;
CREATE TRIGGER trg_js_analysis_records_upd BEFORE UPDATE ON js_analysis_records
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- Reusable task description/goal presets. nkey is the normalized, case-insensitive
-- identity used to reject visually equivalent duplicate names.
CREATE TABLE IF NOT EXISTS task_templates (
    id          BIGSERIAL PRIMARY KEY,
    name        TEXT NOT NULL,
    nkey        TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL,
    goal        TEXT NOT NULL,
    -- Preset task category; nulled when the category is deleted (same as tasks.category_id, non-blocking).
    category_id     BIGINT REFERENCES task_categories(id) ON DELETE SET NULL,
    -- Preset task-level intercept/allow rule snapshot (an array of AssetInterceptRuleInput); poured into the new
    -- task when the template is applied.
    intercept_rules JSONB NOT NULL DEFAULT '[]',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- Backfills older databases (already released; the column is added with IF NOT EXISTS).
ALTER TABLE task_templates ADD COLUMN IF NOT EXISTS category_id BIGINT REFERENCES task_categories(id) ON DELETE SET NULL;
ALTER TABLE task_templates ADD COLUMN IF NOT EXISTS intercept_rules JSONB NOT NULL DEFAULT '[]';
CREATE INDEX IF NOT EXISTS idx_task_templates_updated ON task_templates(updated_at DESC, id DESC);
DROP TRIGGER IF EXISTS trg_task_templates_upd ON task_templates;
CREATE TRIGGER trg_task_templates_upd BEFORE UPDATE ON task_templates
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- Direct, read-only task context inheritance. Relations are intentionally not
-- recursive: a task sees only the source tasks explicitly chosen at creation.
CREATE TABLE IF NOT EXISTS task_relations (
    task_id        BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    source_task_id BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (task_id, source_task_id),
    CONSTRAINT ck_task_relation_not_self CHECK (task_id <> source_task_id)
);
CREATE INDEX IF NOT EXISTS idx_task_relations_source ON task_relations(source_task_id);

-- Task/asset provenance supplements the legacy assets.task_ids association. The
-- array remains the compatibility source for existing query and cleanup paths;
-- this relation records how each association was obtained for operator review.
CREATE TABLE IF NOT EXISTS task_asset_links (
    task_id        BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    asset_id       BIGINT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    source         TEXT NOT NULL DEFAULT 'system',
    source_summary TEXT NOT NULL DEFAULT '',
    source_node_id BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (task_id, asset_id)
);
CREATE INDEX IF NOT EXISTS idx_task_asset_links_asset ON task_asset_links(asset_id, task_id);
CREATE INDEX IF NOT EXISTS idx_task_asset_links_node ON task_asset_links(source_node_id)
    WHERE source_node_id IS NOT NULL;
DROP TRIGGER IF EXISTS trg_task_asset_links_upd ON task_asset_links;
CREATE TRIGGER trg_task_asset_links_upd BEFORE UPDATE ON task_asset_links
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- Keep provenance rows synchronized when existing asset upsert paths append or
-- remove task ids. Detailed callers overwrite the generic source after upsert.
CREATE OR REPLACE FUNCTION sync_task_asset_links() RETURNS trigger AS $$
BEGIN
    INSERT INTO task_asset_links(task_id, asset_id, source, source_summary)
    SELECT task.id, NEW.id, 'system', 'linked automatically while the task was running'
    FROM unnest(NEW.task_ids) AS requested(task_id)
    JOIN tasks task ON task.id=requested.task_id AND task.deleted_at IS NULL
    ON CONFLICT (task_id, asset_id) DO NOTHING;

    DELETE FROM task_asset_links link
    WHERE link.asset_id=NEW.id
      AND NOT (link.task_id=ANY(NEW.task_ids));
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS trg_assets_task_links ON assets;
CREATE TRIGGER trg_assets_task_links AFTER INSERT OR UPDATE OF task_ids ON assets
    FOR EACH ROW EXECUTE FUNCTION sync_task_asset_links();

-- Existing installations receive an auditable legacy source without rewriting
-- task_ids. Ignore stale array ids that no longer resolve to a live task.
INSERT INTO task_asset_links(task_id, asset_id, source, source_summary)
SELECT task.id, asset.id, 'legacy', 'migrated from historical task-asset links'
FROM assets asset
CROSS JOIN LATERAL unnest(asset.task_ids) AS requested(task_id)
JOIN tasks task ON task.id=requested.task_id AND task.deleted_at IS NULL
ON CONFLICT (task_id, asset_id) DO NOTHING;

-- Ordered task-level LLM failover chain. A quota-exhausted entry is skipped
-- until the user saves/resets the chain, which clears all failure state.
CREATE TABLE IF NOT EXISTS task_llm_profiles (
    task_id          BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    profile_id       BIGINT NOT NULL REFERENCES llm_profiles(id) ON DELETE CASCADE,
    position         INTEGER NOT NULL CHECK (position >= 0),
    status           TEXT NOT NULL DEFAULT 'ready'
                       CHECK (status IN ('ready','quota_exhausted')),
    last_error       TEXT,
    exhausted_at     TIMESTAMPTZ,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (task_id, profile_id),
    UNIQUE (task_id, position)
);
CREATE INDEX IF NOT EXISTS idx_task_llm_profiles_order ON task_llm_profiles(task_id, position);
CREATE INDEX IF NOT EXISTS idx_task_llm_profiles_profile ON task_llm_profiles(profile_id, task_id);
CREATE INDEX IF NOT EXISTS idx_tasks_llm_profile ON tasks(llm_profile_id) WHERE llm_profile_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_tasks_active_llm_profile ON tasks(active_llm_profile_id) WHERE active_llm_profile_id IS NOT NULL;
DROP TRIGGER IF EXISTS trg_task_llm_profiles_upd ON task_llm_profiles;
CREATE TRIGGER trg_task_llm_profiles_upd BEFORE UPDATE ON task_llm_profiles
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- One-time-compatible backfill: old pinned tasks become one-entry chains. A user
-- can still clear the chain later because the update path also clears the legacy
-- llm_profile_id column, preventing this block from re-adding it on restart.
INSERT INTO task_llm_profiles(task_id, profile_id, position)
SELECT t.id, t.llm_profile_id, 0
FROM tasks t
WHERE t.llm_profile_id IS NOT NULL
  AND NOT EXISTS (SELECT 1 FROM task_llm_profiles x WHERE x.task_id=t.id)
ON CONFLICT DO NOTHING;
UPDATE tasks t
SET active_llm_profile_id = t.llm_profile_id
WHERE t.active_llm_profile_id IS NULL
  AND t.llm_profile_id IS NOT NULL
  AND EXISTS (SELECT 1 FROM task_llm_profiles x WHERE x.task_id=t.id AND x.profile_id=t.llm_profile_id);

-- Task test scope (the asset-coverage denominator + the authorization boundary).
--   auto-filled (source='auto'): insertAssets adds a conservative scope at the top level, matching the asset
--     (root_domain -> root_domain, subdomain/service/endpoint -> subdomain(host), ip -> ip); types the worker
--     inserted explicitly (side-effect derived assets do not enter the scope; hooks sit at the handler top
--     level, derivation inside the db layer).
--   agent-filled (source='agent'): add_task_scope adds company/root_domain/subdomain/ip.
-- Coverage = the share (numerator) of assets matching active rows (denominator) that a fact node anchored.
CREATE TABLE IF NOT EXISTS task_scope (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL CHECK (kind IN ('company','root_domain','subdomain','dependency','ip','cidr','icp','keyword')),
    company_id  BIGINT REFERENCES companies(id) ON DELETE CASCADE,  -- kind='company'
    domain      TEXT,          -- root_domain / subdomain
    net         CIDR,          -- ip / cidr
    value       TEXT,          -- icp / keyword
    source      TEXT NOT NULL DEFAULT 'auto' CHECK (source IN ('auto','agent','manual','program','dependency')),
    reason      TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- Upgrading older databases: widen the task scope so it recognizes the same things the company scope's single textarea does.
ALTER TABLE task_scope ADD COLUMN IF NOT EXISTS value TEXT;
-- Explicit exclusions: an open-scope program authorizes everything the company owns
-- EXCEPT rows the program lists as out of scope. task_scope itself has no negative
-- rows, so exclusions live here and the reachability gate subtracts them.
CREATE TABLE IF NOT EXISTS task_scope_exclusion (
    id         BIGSERIAL PRIMARY KEY,
    task_id    BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    domain     TEXT,
    reason     TEXT,
    source     TEXT NOT NULL DEFAULT 'program',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_task_scope_exclusion_task ON task_scope_exclusion(task_id);

-- Surface spend: intents spent per surface, so a bounded number of failed attempts
-- auto-closes it as out_of_budget (BugBunny-style discipline; 499 kept spending with
-- no counter at all).
CREATE TABLE IF NOT EXISTS surface_spend (
    task_id  BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    surface  TEXT NOT NULL,
    intents  INTEGER NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (task_id, surface)
);

-- Surface verdicts: the closure state a planner gives an explored surface, so effort
-- stops drifting into already-closed trees (task 499 spent 188 intents after its last
-- finding with no such state).
CREATE TABLE IF NOT EXISTS surface_verdict (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    surface     TEXT NOT NULL,
    verdict     TEXT NOT NULL CHECK (verdict IN ('verified','not_confirmed','out_of_budget','blocked')),
    note        TEXT NOT NULL DEFAULT '',
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, surface)
);

-- Access-state ledger: what the target's edge actually answers for one host/path, so a
-- gated surface is recorded evidence instead of being rediscovered as a plain 404.
CREATE TABLE IF NOT EXISTS surface_access_state (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    host        TEXT NOT NULL,
    path        TEXT NOT NULL,
    state       TEXT NOT NULL,
    http_status INTEGER NOT NULL DEFAULT 0,
    challenge   TEXT NOT NULL DEFAULT '',
    evidence    TEXT NOT NULL DEFAULT '',
    checked_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, host, path)
);

-- Dependency edges: hosts an in-scope target actually uses (API gateway origin, CDN,
-- identity, storage). They are reachable by dependency, not discovered as new targets,
-- and keep provenance so a report can cite how the host was learned.
CREATE TABLE IF NOT EXISTS task_dependency_host (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    host        TEXT NOT NULL,
    provenance  TEXT NOT NULL DEFAULT '',
    source_host TEXT NOT NULL DEFAULT '',
    -- Accession contract learned from the host's own challenge (Azure APIM names the
    -- required subscription-key header and realm path in WWW-Authenticate).
    gateway          TEXT NOT NULL DEFAULT '',
    accession_header TEXT NOT NULL DEFAULT '',
    realm_path       TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, host)
);
ALTER TABLE task_dependency_host ADD COLUMN IF NOT EXISTS gateway TEXT NOT NULL DEFAULT '';
ALTER TABLE task_dependency_host ADD COLUMN IF NOT EXISTS accession_header TEXT NOT NULL DEFAULT '';
ALTER TABLE task_dependency_host ADD COLUMN IF NOT EXISTS realm_path TEXT NOT NULL DEFAULT '';

-- Materialized dependency closure: every host reachable from an in-scope entry host
-- through the dependency edges above, at any depth. task_dependency_host stores one
-- hop per observed response; this table is the explicit closure the authorization
-- fallback reads, so a dependency of a dependency (in-scope target -> API gateway ->
-- identity host) is authorized and its chain is citable. Recomputed per task after
-- ingestion; `path` keeps the host chain for provenance.
CREATE TABLE IF NOT EXISTS task_dependency_closure (
    task_id     BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    host        TEXT NOT NULL,
    depth       INTEGER NOT NULL DEFAULT 1,
    root_host   TEXT NOT NULL DEFAULT '',
    path        TEXT NOT NULL DEFAULT '',
    provenance  TEXT NOT NULL DEFAULT '',
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (task_id, host)
);

-- Program-declared scope is imported with its own provenance so an operator can tell
-- declared assets from agent-discovered ones (and re-import idempotently).
ALTER TABLE task_scope DROP CONSTRAINT IF EXISTS task_scope_source_check;
ALTER TABLE task_scope ADD CONSTRAINT task_scope_source_check
    CHECK (source IN ('auto','agent','manual','program','dependency'));
ALTER TABLE task_scope DROP CONSTRAINT IF EXISTS task_scope_kind_check;
ALTER TABLE task_scope ADD CONSTRAINT task_scope_kind_check
    CHECK (kind IN ('company','root_domain','subdomain','dependency','ip','cidr','icp','keyword'));
-- Audit trail for every task_scope mutation. The incident that motivated this
-- table: a worker pre-run auto-loosened scope for two foreign hosts, then the
-- planner probed them; task_scope itself recorded no actor, no reason, no time.
CREATE TABLE IF NOT EXISTS task_scope_audit (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT NOT NULL,
    scope_id    BIGINT,
    action      TEXT NOT NULL CHECK (action IN ('add','remove','update')),
    kind        TEXT,
    domain      TEXT,
    net         CIDR,
    value       TEXT,
    source      TEXT,
    reason      TEXT,
    actor       TEXT NOT NULL DEFAULT 'system',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_task_scope_audit_task ON task_scope_audit(task_id, id DESC);

CREATE OR REPLACE FUNCTION audit_task_scope_change() RETURNS trigger LANGUAGE plpgsql AS $fn$
DECLARE
    override_actor TEXT := NULLIF(current_setting('obsidra.scope_actor', true), '');
    derived        TEXT;
    row_task BIGINT; row_scope BIGINT; row_kind TEXT; row_domain TEXT;
    row_net CIDR; row_value TEXT; row_source TEXT; row_reason TEXT;
BEGIN
    IF TG_OP = 'DELETE' THEN
        row_task := OLD.task_id; row_scope := OLD.id; row_kind := OLD.kind;
        row_domain := OLD.domain; row_net := OLD.net; row_value := OLD.value;
        row_source := OLD.source; row_reason := OLD.reason;
    ELSE
        row_task := NEW.task_id; row_scope := NEW.id; row_kind := NEW.kind;
        row_domain := NEW.domain; row_net := NEW.net; row_value := NEW.value;
        row_source := NEW.source; row_reason := NEW.reason;
    END IF;
    derived := CASE COALESCE(row_source,'')
        WHEN 'auto' THEN 'discovery'
        WHEN 'agent' THEN 'agent'
        WHEN 'manual' THEN 'operator'
        ELSE 'system'
    END;
    INSERT INTO task_scope_audit(task_id, scope_id, action, kind, domain, net, value, source, reason, actor)
    VALUES (row_task, row_scope,
            CASE TG_OP WHEN 'INSERT' THEN 'add' WHEN 'DELETE' THEN 'remove' ELSE 'update' END,
            row_kind, row_domain, row_net, row_value, row_source, row_reason,
            COALESCE(override_actor, derived));
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END $fn$;

DROP TRIGGER IF EXISTS trg_task_scope_audit ON task_scope;
CREATE TRIGGER trg_task_scope_audit AFTER INSERT OR UPDATE OR DELETE ON task_scope
    FOR EACH ROW EXECUTE FUNCTION audit_task_scope_change();

-- Dedupe: the same scope of the same task is stored only once (auto-filled batch inserts rely on this for idempotency).
DROP INDEX IF EXISTS uq_task_scope;
CREATE UNIQUE INDEX IF NOT EXISTS uq_task_scope_v2 ON task_scope(
    task_id, kind, COALESCE(domain,''), COALESCE(net::text,''), COALESCE(company_id,0), COALESCE(value,''));
CREATE INDEX IF NOT EXISTS idx_ts_domain  ON task_scope(domain) WHERE kind IN ('root_domain','subdomain');
CREATE INDEX IF NOT EXISTS idx_ts_net     ON task_scope USING GIST(net inet_ops) WHERE kind IN ('ip','cidr');
CREATE INDEX IF NOT EXISTS idx_ts_company ON task_scope(company_id) WHERE kind = 'company';

-- =====================================================================
-- E. Agents / prompt templates / variable catalog
-- =====================================================================
CREATE TABLE IF NOT EXISTS agents (
    id                BIGSERIAL PRIMARY KEY,
    key               TEXT NOT NULL UNIQUE CHECK (key ~ '^[a-z][a-z0-9_]*$'),
    name              TEXT NOT NULL,
    description       TEXT,
    role              TEXT NOT NULL,
    builtin           BOOLEAN NOT NULL DEFAULT true,
    enabled           BOOLEAN NOT NULL DEFAULT true,
    llm_profile_id    BIGINT REFERENCES llm_profiles(id) ON DELETE SET NULL,
    current_prompt_id BIGINT,
    max_turns         INTEGER NOT NULL DEFAULT 0,
    run_seconds       INTEGER NOT NULL DEFAULT 1200,
    web_search        BOOLEAN NOT NULL DEFAULT false,
    interactive_shell BOOLEAN NOT NULL DEFAULT false,
    wrapup_prompt     TEXT NOT NULL DEFAULT '',
    wrapup_max_turns  INTEGER NOT NULL DEFAULT 0,
    task_timeout_wrapup_prompt    TEXT NOT NULL DEFAULT '',
    task_timeout_wrapup_max_turns INTEGER NOT NULL DEFAULT 0,
    trigger_run_mode     TEXT    NOT NULL DEFAULT 'serial'  CHECK (trigger_run_mode IN ('serial','parallel')),
    trigger_merge_mode   TEXT    NOT NULL DEFAULT 'all' CHECK (trigger_merge_mode IN ('by_task','all','none')),
    trigger_max_parallel INTEGER NOT NULL DEFAULT 5,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT agents_role_ck CHECK (role IN ('goals','main','planner','worker','assistant'))
);
-- Add-column migration (already released; older databases get the column added, new databases already have it in
-- CREATE. No CHECK on the migration: existing rows stay safe + the backend write whitelist is the backstop).
ALTER TABLE agents ADD COLUMN IF NOT EXISTS trigger_run_mode     TEXT    NOT NULL DEFAULT 'serial';
ALTER TABLE agents ADD COLUMN IF NOT EXISTS trigger_merge_mode   TEXT    NOT NULL DEFAULT 'all';
ALTER TABLE agents ADD COLUMN IF NOT EXISTS trigger_max_parallel INTEGER NOT NULL DEFAULT 5;
-- per-agent LLM binding (agent-level default model): the column has been in the CREATE above since the first
-- version; this ALTER only backstops very old databases (idempotent).
ALTER TABLE agents ADD COLUMN IF NOT EXISTS llm_profile_id BIGINT REFERENCES llm_profiles(id) ON DELETE SET NULL;
-- run_seconds default wall clock per run 600 -> 1200: changes only the column default (affecting future inserts),
-- leaving existing rows alone.
ALTER TABLE agents ALTER COLUMN run_seconds SET DEFAULT 1200;
CREATE INDEX IF NOT EXISTS idx_agents_llm_profile ON agents(llm_profile_id) WHERE llm_profile_id IS NOT NULL;
DROP TRIGGER IF EXISTS trg_agents_upd ON agents;
CREATE TRIGGER trg_agents_upd BEFORE UPDATE ON agents
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS agent_prompts (
    id            BIGSERIAL PRIMARY KEY,
    agent_id      BIGINT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    version       INT NOT NULL,
    template_text TEXT NOT NULL,
    note          TEXT,
    updated_by    TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (agent_id, version)
);
-- Circular foreign key: agents.current_prompt_id -> agent_prompts.id (must be added after both tables exist)
DO $$ BEGIN
    ALTER TABLE agents ADD CONSTRAINT fk_agents_curprompt
        FOREIGN KEY (current_prompt_id) REFERENCES agent_prompts(id) ON DELETE SET NULL;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

CREATE TABLE IF NOT EXISTS agent_prompt_vars (
    id          BIGSERIAL PRIMARY KEY,
    agent_id    BIGINT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    var_name    TEXT NOT NULL,
    description TEXT,
    example     TEXT,
    source      TEXT NOT NULL CHECK (source IN ('exploration','runtime','distilled')),
    UNIQUE (agent_id, var_name)
);

-- =====================================================================
-- F. MCP servers
-- =====================================================================
CREATE TABLE IF NOT EXISTS mcp_servers (
    id          BIGSERIAL PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    transport   TEXT NOT NULL CHECK (transport IN ('stdio','http','sse')),
    command     TEXT,
    args        JSONB NOT NULL DEFAULT '[]',
    env         JSONB NOT NULL DEFAULT '{}',
    url         TEXT,
    enabled     BOOLEAN NOT NULL DEFAULT true,
    insecure    BOOLEAN NOT NULL DEFAULT false,  -- http: skip TLS certificate verification (self-signed certificates, issue #108)
    tools_checked_at TIMESTAMPTZ,                -- freshness: last live tools/list verification attempt
    tools_check_error TEXT NOT NULL DEFAULT '',   -- non-empty when that attempt failed
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Allow legacy MCP SSE servers on databases created before SSE support.
ALTER TABLE mcp_servers DROP CONSTRAINT IF EXISTS mcp_servers_transport_check;
ALTER TABLE mcp_servers ADD CONSTRAINT mcp_servers_transport_check
    CHECK (transport IN ('stdio','http','sse'));
-- Backfills older databases (schema.sql is Exec'd on every start).
ALTER TABLE mcp_servers ADD COLUMN IF NOT EXISTS insecure BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE mcp_servers ADD COLUMN IF NOT EXISTS tools_checked_at TIMESTAMPTZ;
ALTER TABLE mcp_servers ADD COLUMN IF NOT EXISTS tools_check_error TEXT NOT NULL DEFAULT '';
DROP TRIGGER IF EXISTS trg_mcp_upd ON mcp_servers;
CREATE TRIGGER trg_mcp_upd BEFORE UPDATE ON mcp_servers
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS mcp_tools_cache (
    id            BIGSERIAL PRIMARY KEY,
    server_id     BIGINT NOT NULL REFERENCES mcp_servers(id) ON DELETE CASCADE,
    tool_name     TEXT NOT NULL,
    description   TEXT,
    schema        JSONB,
    discovered_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (server_id, tool_name)
);

-- =====================================================================
-- G. Visibility: agent × mcp / skill
-- =====================================================================
CREATE TABLE IF NOT EXISTS agent_visibility (
    agent_id      BIGINT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    resource_kind TEXT   NOT NULL CHECK (resource_kind IN ('mcp')),
    resource_id   BIGINT NOT NULL,
    mcp_tool_name TEXT   NOT NULL DEFAULT '',
    enabled       BOOLEAN NOT NULL DEFAULT true,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (agent_id, resource_kind, resource_id, mcp_tool_name)
);
CREATE INDEX IF NOT EXISTS idx_vis_resource ON agent_visibility(resource_kind, resource_id);

CREATE TABLE IF NOT EXISTS agent_skill_visibility (
    agent_id   BIGINT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    skill_name TEXT   NOT NULL,
    enabled    BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (agent_id, skill_name)
);
CREATE INDEX IF NOT EXISTS idx_askv_skill ON agent_skill_visibility(skill_name);

-- Skill call ledger (see db/skill_usage.go). One row per Skill() call, recording dimensions only, no body.
-- Deliberately no foreign keys: stats must survive task/session deletion (same as llm_usage), and a skill
-- itself is only a directory name on the filesystem with no table behind it.
CREATE TABLE IF NOT EXISTS skill_usage (
    id             BIGSERIAL PRIMARY KEY,
    ts             TIMESTAMPTZ NOT NULL DEFAULT now(),
    skill          TEXT NOT NULL,
    agent_key      TEXT,
    task_id        BIGINT,
    exploration_id BIGINT,
    intent_id      BIGINT,
    session_id     TEXT,
    args_len       INTEGER NOT NULL DEFAULT 0,
    -- false = the model named a skill that does not exist (no hit). Such rows are kept too: they reflect
    -- "wanted it but it was missing", which is the evidence for adding that skill.
    found          BOOLEAN NOT NULL DEFAULT true
);
CREATE INDEX IF NOT EXISTS idx_skill_usage_skill ON skill_usage(skill, ts DESC);
CREATE INDEX IF NOT EXISTS idx_skill_usage_task  ON skill_usage(task_id);

-- Tool call ledger (see db/tool_usage.go). One row per actual CoreTool.Call, recording attribution
-- dimensions only, not the tool arguments or the returned content. Deliberately no foreign keys, so stats
-- survive deletion of a task, session, or custom tool.
CREATE TABLE IF NOT EXISTS tool_usage (
    id             BIGSERIAL PRIMARY KEY,
    ts             TIMESTAMPTZ NOT NULL DEFAULT now(),
    tool_key       TEXT NOT NULL,
    agent_key      TEXT,
    task_id        BIGINT,
    exploration_id BIGINT,
    intent_id      BIGINT,
    session_id     TEXT
);
CREATE INDEX IF NOT EXISTS idx_tool_usage_tool ON tool_usage(tool_key, ts DESC);
CREATE INDEX IF NOT EXISTS idx_tool_usage_task ON tool_usage(task_id);

-- =====================================================================
-- H. Built-in tool catalog
-- =====================================================================
CREATE TABLE IF NOT EXISTS tools (
    key         TEXT PRIMARY KEY,
    system      BOOLEAN NOT NULL DEFAULT true,
    description TEXT    NOT NULL DEFAULT '',
    schema      JSONB   NOT NULL DEFAULT '{}',
    agents      JSONB   NOT NULL DEFAULT '[]',
    enabled     BOOLEAN NOT NULL DEFAULT true,
    kind        TEXT    NOT NULL DEFAULT 'builtin',
    exec        JSONB   NOT NULL DEFAULT '{}',
    deferred    BOOLEAN NOT NULL DEFAULT false,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
DROP TRIGGER IF EXISTS trg_tools_upd ON tools;
CREATE TRIGGER trg_tools_upd BEFORE UPDATE ON tools
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =====================================================================
-- I. Conversations (chat page)
-- =====================================================================
CREATE TABLE IF NOT EXISTS conversations (
    id             BIGSERIAL PRIMARY KEY,
    agent_key      TEXT NOT NULL,
    title          TEXT NOT NULL DEFAULT '',
    llm_profile_id BIGINT REFERENCES llm_profiles(id) ON DELETE SET NULL,
    pinned_at      TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE conversations ADD COLUMN IF NOT EXISTS pinned_at TIMESTAMPTZ;
CREATE INDEX IF NOT EXISTS idx_conversations_llm_profile ON conversations(llm_profile_id) WHERE llm_profile_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_conversations_pinned ON conversations(pinned_at DESC) WHERE pinned_at IS NOT NULL;
DROP TRIGGER IF EXISTS trg_conversations_upd ON conversations;
CREATE TRIGGER trg_conversations_upd BEFORE UPDATE ON conversations
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS conversation_activities (
    id                 BIGSERIAL PRIMARY KEY,
    conversation_id    BIGINT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    worker             TEXT,
    kind               TEXT,
    tool               TEXT,
    tool_use_id        TEXT,
    is_error           BOOLEAN NOT NULL DEFAULT false,
    summary            TEXT,
    detail             TEXT,
    input_tokens       INTEGER,
    output_tokens      INTEGER,
    cache_read_tokens  INTEGER,
    cache_write_tokens INTEGER,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_conv_act ON conversation_activities(conversation_id, id);
CREATE INDEX IF NOT EXISTS idx_conv_act_tool_call ON conversation_activities(conversation_id, tool_use_id, id)
  WHERE kind IN ('tool_use', 'tool_result');

-- =====================================================================
-- J. Agent triggers
-- =====================================================================
CREATE TABLE IF NOT EXISTS agent_triggers (
    id                          BIGSERIAL PRIMARY KEY,
    agent_key                   TEXT NOT NULL,
    enabled                     BOOLEAN NOT NULL DEFAULT true,
    interval_sec                INTEGER NOT NULL DEFAULT 0,
    on_finding                  BOOLEAN NOT NULL DEFAULT false,
    on_goal_met                 BOOLEAN NOT NULL DEFAULT false,
    on_task_timeout             BOOLEAN NOT NULL DEFAULT false,
    on_tool_call                BOOLEAN NOT NULL DEFAULT false,
    on_task_create              BOOLEAN NOT NULL DEFAULT false,
    interval_message            TEXT NOT NULL DEFAULT '',
    finding_message             TEXT NOT NULL DEFAULT '',
    goal_message                TEXT NOT NULL DEFAULT '',
    task_timeout_message        TEXT NOT NULL DEFAULT '',
    tool_call_message           TEXT NOT NULL DEFAULT '',
    task_create_message         TEXT NOT NULL DEFAULT '',
    tool_names                  TEXT NOT NULL DEFAULT '',
    last_fire                   TIMESTAMPTZ,
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_agent_triggers_agent ON agent_triggers(agent_key);
-- Add-column migration (already released; older databases get the columns added, new databases already have
-- them in CREATE, and the ALTER is a no-op). Idempotent, safe to re-run on every start.
ALTER TABLE agent_triggers ADD COLUMN IF NOT EXISTS on_tool_call        BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE agent_triggers ADD COLUMN IF NOT EXISTS tool_call_message   TEXT    NOT NULL DEFAULT '';
ALTER TABLE agent_triggers ADD COLUMN IF NOT EXISTS tool_names          TEXT    NOT NULL DEFAULT '';
ALTER TABLE agent_triggers ADD COLUMN IF NOT EXISTS on_task_create      BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE agent_triggers ADD COLUMN IF NOT EXISTS task_create_message TEXT    NOT NULL DEFAULT '';
DROP TRIGGER IF EXISTS trg_agent_triggers_upd ON agent_triggers;
CREATE TRIGGER trg_agent_triggers_upd BEFORE UPDATE ON agent_triggers
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS scheduler_state (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL DEFAULT ''
);

-- SV-4 (schema v49): scheduler_events is the scheduler outbox. A producer
-- enqueues an event by key (INSERT ... ON CONFLICT (key) DO NOTHING makes
-- the enqueue idempotent across replicas/restarts, replacing watermark-only
-- dedupe); a consumer drains PendingSchedulerEvents (fired_at IS NULL,
-- oldest first), then MarkSchedulerEventFired stamps it or
-- DeleteSchedulerEvent removes it. No pre-clean: the table is new in v49,
-- so no pre-existing row can violate anything. v50 adds claimed_at: a
-- consumer claims an event atomically (ClaimSchedulerEvent stamps
-- claimed_at=now() only when unclaimed or the prior claim's lease has
-- expired), and PendingSchedulerEvents hides fresh-claimed rows until
-- their 60-second lease lapses — closing the two-consumer double-fire
-- window. Existing rows get claimed_at NULL = unclaimed.
CREATE TABLE IF NOT EXISTS scheduler_events (
    key        TEXT PRIMARY KEY,
    kind       TEXT NOT NULL DEFAULT '',
    payload    TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    fired_at   TIMESTAMPTZ,
    claimed_at TIMESTAMPTZ
);
-- ALTER pattern for a database where a partial/earlier build already
-- created the table with fewer columns (no-op on a fresh v49 database).
ALTER TABLE scheduler_events ADD COLUMN IF NOT EXISTS kind       TEXT NOT NULL DEFAULT '';
ALTER TABLE scheduler_events ADD COLUMN IF NOT EXISTS payload    TEXT NOT NULL DEFAULT '';
ALTER TABLE scheduler_events ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ NOT NULL DEFAULT now();
ALTER TABLE scheduler_events ADD COLUMN IF NOT EXISTS fired_at   TIMESTAMPTZ;
ALTER TABLE scheduler_events ADD COLUMN IF NOT EXISTS claimed_at TIMESTAMPTZ;
CREATE INDEX IF NOT EXISTS idx_scheduler_events_pending ON scheduler_events(created_at) WHERE fired_at IS NULL;

-- KB entries (schema v51): agent-writable experiential playbook memory,
-- ported from sapper-v2's kb design (two-stage retrieval: briefs via search,
-- full detail via Get). Title is the natural key (append-only semantics:
-- re-adding an existing title is a hard error, corrections are new entries
-- or operator edits). task_id is provenance only (no FK: entries must
-- outlive the task that discovered them).
CREATE TABLE IF NOT EXISTS kb_entries (
    id          BIGSERIAL PRIMARY KEY,
    title       TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    detail      TEXT NOT NULL DEFAULT '',
    commands    JSONB NOT NULL DEFAULT '[]'::jsonb,
    tags        JSONB NOT NULL DEFAULT '[]'::jsonb,
    source      TEXT NOT NULL DEFAULT '',
    task_id     BIGINT NOT NULL DEFAULT 0,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Legislation proposals (schema v52): automated drafts of KB entries mined
-- from hunt-memory clusters (P6). Nothing auto-applies: a proposal carries
-- the would-be KB entry (title/description/detail/commands/tags) plus its
-- evidence basis (cluster stats as JSONB), and stays pending until an
-- agent/operator applies it (creating the KB entry and stamping
-- applied_kb_id) or dismisses it. The partial unique index makes the
-- pending title the dedupe key: the generator can re-run daily without
-- piling up identical drafts, while an applied/dismissed title may be
-- proposed again later. kind is 'kb' in this pass (prompt diffs may follow).
CREATE TABLE IF NOT EXISTS legislation_proposals (
    id            BIGSERIAL PRIMARY KEY,
    kind          TEXT NOT NULL DEFAULT 'kb',
    title         TEXT NOT NULL,
    description   TEXT NOT NULL DEFAULT '',
    detail        TEXT NOT NULL DEFAULT '',
    commands      JSONB NOT NULL DEFAULT '[]'::jsonb,
    tags          JSONB NOT NULL DEFAULT '[]'::jsonb,
    basis         JSONB NOT NULL DEFAULT '{}'::jsonb,
    status        TEXT NOT NULL DEFAULT 'pending'
                  CHECK (status IN ('pending','applied','dismissed')),
    applied_kb_id BIGINT NOT NULL DEFAULT 0,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_legislation_pending_title
    ON legislation_proposals(title) WHERE status = 'pending';
CREATE INDEX IF NOT EXISTS idx_legislation_status ON legislation_proposals(status, id);

-- =====================================================================
-- K. Intercept rules
-- =====================================================================
CREATE TABLE IF NOT EXISTS intercept_rules (
    id              BIGSERIAL PRIMARY KEY,
    name            TEXT NOT NULL,
    enabled         BOOLEAN NOT NULL DEFAULT true,
    priority        INTEGER NOT NULL DEFAULT 0,
    match_target    TEXT NOT NULL CHECK (match_target IN ('tool_name', 'tool_input')),
    match_type      TEXT NOT NULL CHECK (match_type IN ('string', 'regex')),
    pattern         TEXT NOT NULL,
    action          TEXT NOT NULL CHECK (action IN ('allow', 'deny', 'ask')),
    message         TEXT NOT NULL DEFAULT '',
    timeout_enabled BOOLEAN NOT NULL DEFAULT true,
    timeout_seconds INTEGER NOT NULL DEFAULT 60,
    timeout_action  TEXT    NOT NULL DEFAULT 'deny',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
DROP TRIGGER IF EXISTS trg_intercept_rules_upd ON intercept_rules;
CREATE TRIGGER trg_intercept_rules_upd BEFORE UPDATE ON intercept_rules
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS intercept_pending (
    id              BIGSERIAL PRIMARY KEY,
    rule_id         BIGINT REFERENCES intercept_rules(id) ON DELETE SET NULL,
    conversation_id BIGINT REFERENCES conversations(id) ON DELETE CASCADE,
    task_id         TEXT,
    agent_name      TEXT NOT NULL DEFAULT '',
    tool_name       TEXT NOT NULL,
    tool_input      JSONB NOT NULL DEFAULT '{}',
    status          TEXT NOT NULL DEFAULT 'pending'
                        CHECK (status IN ('pending', 'allowed', 'denied', 'timeout')),
    -- Decision reason: the rule message when a rule matched; the model's short reason when the LLM
    -- fallback decided (prefix [model]).
    reason          TEXT NOT NULL DEFAULT '',
    decided_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_intercept_pending_status ON intercept_pending(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_intercept_pending_task   ON intercept_pending(task_id, created_at DESC);
-- Backfills older databases: the reason column (already released; the column is added with IF NOT EXISTS).
ALTER TABLE intercept_pending ADD COLUMN IF NOT EXISTS reason TEXT NOT NULL DEFAULT '';
-- Detail payloads are lazy-loaded; NULL preserves the meaning of legacy history.
ALTER TABLE intercept_pending ADD COLUMN IF NOT EXISTS audit JSONB;
ALTER TABLE intercept_pending ADD COLUMN IF NOT EXISTS decision_source TEXT NOT NULL DEFAULT '';
UPDATE intercept_pending SET decision_source=CASE WHEN rule_id IS NOT NULL THEN 'rule'
 WHEN reason LIKE '[model]%' THEN 'model' ELSE 'unknown' END WHERE decision_source='';

-- =====================================================================
-- L. Findings persistence
-- =====================================================================
CREATE TABLE IF NOT EXISTS findings (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT REFERENCES tasks(id) ON DELETE SET NULL,
    node_id     BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    vulnclass   TEXT NOT NULL DEFAULT '',
    -- Finding name (human-readable title); when empty the UI falls back to vulnclass. severity values:
    -- critical / high / medium / low (no CHECK; whitelist-validated server-side, same as status).
    name        TEXT NOT NULL DEFAULT '',
    severity    TEXT NOT NULL DEFAULT '',
    summary     TEXT NOT NULL DEFAULT '',
    evidence    TEXT NOT NULL DEFAULT '',
    worker      TEXT NOT NULL DEFAULT '',
    asset_ids   JSONB NOT NULL DEFAULT '[]',
    -- Triage status: pending / in_progress / confirmed / resolved / fixed /
    -- false_positive / ignored / duplicate / risk_accepted / needs_evidence /
    -- needs_review / quarantined / primitive. The authoritative CHECK is
    -- ck_findings_status near the integrity-constraint section at the end of
    -- this file; server-side ValidFindingStatus must stay in sync.
    status      TEXT NOT NULL DEFAULT 'pending',
    -- Detailed finding report (Markdown); empty by default, read and shown only on the detail page, kept
    -- out of list endpoints so the payload does not balloon.
    report      TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE findings ADD COLUMN IF NOT EXISTS duplicate_of BIGINT;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'pending';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS name   TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS report TEXT NOT NULL DEFAULT '';
-- Submit-ready report sections captured when the finding is filed, so the deliverable
-- carries root cause, impact and remediation instead of a summary only. They live in
-- their own columns (not inside the free-form Markdown report) because the export and
-- the API read them separately from the agent-written prose.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS description TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS impact      TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS remediation TEXT NOT NULL DEFAULT '';
-- Freeze the acceptance verdict the recorder reached, so a later change to the standard
-- does not silently rewrite history: pending/confirmed/... as before, plus quarantined
-- for a finding whose class no bounty platform pays for. Quarantined findings are kept
-- (an operator can release them) but never enter the deliverable.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS acceptance_reason TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_findings_task ON findings(task_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_findings_time ON findings(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status, created_at DESC);
-- Append-only audit of every finding mutation. The findings row is the projection;
-- this table is the history. Written by every writer (status, severity, name, class,
-- report, verification) so a tampered status/severity is reconstructable.
CREATE TABLE IF NOT EXISTS findings_events (
    id          BIGSERIAL PRIMARY KEY,
    finding_id  BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL DEFAULT '',
    actor       TEXT NOT NULL DEFAULT '',
    from_status TEXT NOT NULL DEFAULT '',
    to_status   TEXT NOT NULL DEFAULT '',
    field       TEXT NOT NULL DEFAULT '',
    old_value   TEXT NOT NULL DEFAULT '',
    new_value   TEXT NOT NULL DEFAULT '',
    note        TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_findings_events_finding ON findings_events(finding_id, id DESC);
-- Atomic observations: what the traffic actually showed, attributed to a task/intent.
-- The findings/facts tables hold conclusions; this is the per-response evidence layer
-- (shape + status + tier), written passively by the observation observer.
CREATE TABLE IF NOT EXISTS observations (
    id             BIGSERIAL PRIMARY KEY,
    task_id        BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    exploration_id BIGINT NOT NULL DEFAULT 0,
    intent_id      BIGINT NOT NULL DEFAULT 0,
    worker         TEXT NOT NULL DEFAULT '',
    host           TEXT NOT NULL DEFAULT '',
    method         TEXT NOT NULL DEFAULT '',
    url_template   TEXT NOT NULL DEFAULT '',
    status         INTEGER NOT NULL DEFAULT 0,
    status_class   TEXT NOT NULL DEFAULT '',
    content_type   TEXT NOT NULL DEFAULT '',
    shape          TEXT NOT NULL DEFAULT '',
    body_hash      TEXT NOT NULL DEFAULT '',
    tier           TEXT NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_observations_task ON observations(task_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_observations_intent ON observations(intent_id);
CREATE INDEX IF NOT EXISTS idx_observations_tier ON observations(tier);
-- Materialized graph entities for an observation (A+B): the endpoint asset and the
-- confirmed fact node, so the planner can cite an observation as a legal anchor.
ALTER TABLE observations ADD COLUMN IF NOT EXISTS asset_id BIGINT NOT NULL DEFAULT 0;
ALTER TABLE observations ADD COLUMN IF NOT EXISTS fact_node_id BIGINT NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS idx_observations_fact ON observations(fact_node_id);
-- The natural key includes `shape`, which can be multi-KB and incompressible: a btree
-- index entry over it exceeds the 8191-byte row limit and every insert fails with
-- SQLSTATE 54000 (task 498 stopped recording this way). Hash the shape in the key.
ALTER TABLE observations DROP CONSTRAINT IF EXISTS observations_task_id_host_method_url_template_status_shape_key;
CREATE UNIQUE INDEX IF NOT EXISTS observations_dedupe_hash
    ON observations (task_id, host, method, url_template, status, (md5(shape)));
-- The "by asset" view reverse-looks-up findings via asset_ids @> '[<id>]'; without this GIN index it is a
-- full table scan.
CREATE INDEX IF NOT EXISTS idx_findings_asset_ids ON findings USING GIN(asset_ids jsonb_path_ops);

-- Browser leases. One non-terminal lease (active, awaiting_approval, degraded,
-- blocked) holds one (engine, profile) pair per task; terminal leases
-- (expired, released, failed) free the pair for a fresh acquire. CDP/MCP
-- bearer tokens never enter this table: they live in process RAM while a
-- session is live and in the 0600 supervisor.json sidecar under artifact_root
-- for crash custody, which archives exclude by design. endpoint is structural
-- control-channel metadata only, and both its key names and its string values
-- are constrained against credential shapes at every nesting depth, so no
-- schema column can hold a bearer (DB-17: values such as "Bearer ..." or
-- "ws://host/?token=..." are rejected too, mirroring browserLeaseEndpointAllowed).
CREATE OR REPLACE FUNCTION browser_lease_endpoint_keys_allowed(endpoint JSONB)
RETURNS BOOLEAN
LANGUAGE sql
IMMUTABLE AS $$
WITH RECURSIVE nodes(node) AS (
    SELECT endpoint WHERE jsonb_typeof(endpoint) = 'object'
    UNION ALL
    SELECT expanded.value
    FROM nodes parent
    CROSS JOIN LATERAL (
        SELECT k.value
        FROM jsonb_each(CASE WHEN jsonb_typeof(parent.node) = 'object'
                             THEN parent.node ELSE '{}'::jsonb END) k
        UNION ALL
        SELECT e.value
        FROM jsonb_array_elements(CASE WHEN jsonb_typeof(parent.node) = 'array'
                                       THEN parent.node ELSE '[]'::jsonb END) e
    ) expanded
    WHERE jsonb_typeof(expanded.value) IN ('object','array','string')
)
SELECT NOT EXISTS (
    SELECT 1 FROM nodes n
    WHERE (
        jsonb_typeof(n.node) = 'object'
        AND EXISTS (
            SELECT 1
            FROM jsonb_object_keys(n.node) k
            WHERE k ~* '(token|secret|bearer|password|passwd|pwd|credential|api[-_]?key)'
        )
    )
    OR (
        jsonb_typeof(n.node) = 'string'
        AND n.node #>> '{}' ~* '(bearer[[:space:]][^[:space:]]+|authorization[[:space:]]*:|[#?&](token|access[-_]?token|refresh[-_]?token|api[-_]?key|secret|password|passwd|pwd|credential|auth[-_]?token)[^=&[:space:]]*=|://[^/[:space:]:]+:[^/[:space:]@]+@)'
    )
)
$$;
CREATE TABLE IF NOT EXISTS browser_leases (
    id                 BIGSERIAL PRIMARY KEY,
    task_id            BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    -- Intent provenance and finding evidence are task-scoped graph rows; a
    -- deleted node or finding detaches the link instead of deleting the lease.
    intent_id          BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    finding_id         BIGINT REFERENCES findings(id) ON DELETE SET NULL,
    -- Opaque link to the protected account vault lease. Accounts are file
    -- vault records, not PostgreSQL rows, so there is deliberately no foreign
    -- key here and no secret can transit through this column.
    account_id         BIGINT,
    engine             TEXT NOT NULL,
    profile_path       TEXT NOT NULL,
    owner              TEXT NOT NULL,
    proxy_policy       TEXT NOT NULL DEFAULT '',
    ua_policy          TEXT NOT NULL DEFAULT '',
    status             TEXT NOT NULL DEFAULT 'active',
    awaiting_operation TEXT NOT NULL DEFAULT '',
    expires_at         TIMESTAMPTZ,
    artifact_root      TEXT NOT NULL DEFAULT '',
    endpoint           JSONB NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(endpoint) = 'object'),
    -- Honest annotation for the latest status transition; for
    -- awaiting_approval it is the pending operation id, mirrored into
    -- awaiting_operation.
    last_detail        TEXT NOT NULL DEFAULT '',
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT ck_browser_leases_status
        CHECK (status IN ('active','awaiting_approval','degraded','blocked','expired','released','failed')),
    CONSTRAINT ck_browser_leases_awaiting
        CHECK (status = 'awaiting_approval' OR awaiting_operation = ''),
    CONSTRAINT ck_browser_leases_endpoint_keys
        CHECK (browser_lease_endpoint_keys_allowed(endpoint))
);
-- The pair is unique among non-terminal leases, so a released, expired or
-- failed lease frees the profile for a fresh acquire.
CREATE UNIQUE INDEX IF NOT EXISTS uq_browser_leases_active
    ON browser_leases(task_id, engine, profile_path)
    WHERE status NOT IN ('expired','released','failed');
CREATE INDEX IF NOT EXISTS idx_browser_leases_task ON browser_leases(task_id, id);
DROP TRIGGER IF EXISTS trg_browser_leases_upd ON browser_leases;
CREATE TRIGGER trg_browser_leases_upd BEFORE UPDATE ON browser_leases
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- Manual retests are their own conversations; the verdict is stored separately from the finding's triage status.
CREATE TABLE IF NOT EXISTS finding_retests (
    id BIGSERIAL PRIMARY KEY,
    finding_id BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    conversation_id BIGINT UNIQUE REFERENCES conversations(id) ON DELETE SET NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','running','completed','failed','stopped')),
    verdict TEXT NOT NULL DEFAULT '' CHECK (verdict IN ('','reproduced','fixed','inconclusive')),
    notes TEXT NOT NULL DEFAULT '',
    snapshot JSONB NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    evidence TEXT NOT NULL DEFAULT '',
    error TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_finding_retests_history ON finding_retests(finding_id, id DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_finding_retests_active ON finding_retests(finding_id)
    WHERE status IN ('pending','running');

-- Deleting a conversation keeps the retest records while releasing retests that had not finished.
CREATE OR REPLACE FUNCTION stop_deleted_conversation_retest() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE finding_retests SET status='stopped', error='retest conversation deleted', finished_at=now()
    WHERE conversation_id=OLD.id AND status IN ('pending','running');
    RETURN OLD;
END;
$$;
DROP TRIGGER IF EXISTS trg_conversation_retest_delete ON conversations;
CREATE TRIGGER trg_conversation_retest_delete BEFORE DELETE ON conversations
    FOR EACH ROW EXECUTE FUNCTION stop_deleted_conversation_retest();

ALTER TABLE findings ADD COLUMN IF NOT EXISTS evidence_version BIGINT NOT NULL DEFAULT 0;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS report_evidence_version BIGINT NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS traffic_evidence_snapshots (
    id TEXT PRIMARY KEY,
    source_traffic_id TEXT NOT NULL,
    captured_at BIGINT NOT NULL,
    url TEXT NOT NULL,
    method TEXT NOT NULL,
    status INTEGER NOT NULL,
    content_type TEXT NOT NULL DEFAULT '',
    req_head TEXT NOT NULL,
    resp_head TEXT NOT NULL,
    req_hash TEXT NOT NULL,
    resp_hash TEXT NOT NULL,
    req_len BIGINT NOT NULL,
    resp_len BIGINT NOT NULL,
    unreferenced_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS finding_traffic_bindings (
    id BIGSERIAL PRIMARY KEY,
    finding_id BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    snapshot_id TEXT NOT NULL REFERENCES traffic_evidence_snapshots(id),
    role TEXT NOT NULL DEFAULT 'supporting',
    note TEXT NOT NULL DEFAULT '',
    position INTEGER NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(finding_id, snapshot_id)
);
CREATE INDEX IF NOT EXISTS idx_finding_traffic_order ON finding_traffic_bindings(finding_id, position, id);
CREATE INDEX IF NOT EXISTS idx_finding_traffic_snapshot ON finding_traffic_bindings(snapshot_id);

-- Host-executed artifact receipts: the second evidence kind, for findings whose proof is
-- an artifact (APK, binary, file) rather than HTTP traffic. The host fetches the artifact
-- itself, runs the reviewer's command twice (on the fetched bytes and on a host-mutated
-- copy) and only records the receipt when the expected output appears from the real
-- artifact and disappears from the mutated one. That mutation is the negative control:
-- a command that merely echoes the expected text reproduces it from the mutated copy too
-- and is refused. A passing receipt is what lets a non-HTTP finding reach verified/POE 3.
CREATE TABLE IF NOT EXISTS finding_receipts (
    id             BIGSERIAL PRIMARY KEY,
    finding_id     BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    artifact_url   TEXT NOT NULL,
    artifact_sha256 TEXT NOT NULL,
    command        TEXT NOT NULL,
    expected       TEXT NOT NULL,
    output_digest  TEXT NOT NULL,
    output_excerpt TEXT NOT NULL DEFAULT '',
    control_ok     BOOLEAN NOT NULL DEFAULT false,
    created_by     TEXT NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_finding_receipts_finding ON finding_receipts(finding_id, id DESC);

-- =====================================================================
-- M. Backend log persistence
-- =====================================================================
CREATE TABLE IF NOT EXISTS server_logs (
    id         BIGSERIAL PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    level      TEXT NOT NULL DEFAULT 'info',
    tag        TEXT NOT NULL DEFAULT '',
    text       TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_server_logs_id ON server_logs(id DESC);

-- Independent /btw history and the latest provider-ready main checkpoint.
CREATE TABLE IF NOT EXISTS side_question_sessions (
    session_key TEXT PRIMARY KEY,
    conversation_id BIGINT REFERENCES conversations(id) ON DELETE CASCADE,
    task_id BIGINT REFERENCES tasks(id) ON DELETE CASCADE,
    exploration_id BIGINT REFERENCES explorations(id) ON DELETE CASCADE,
    intent_id BIGINT REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    run_id BIGINT NOT NULL,
    version BIGINT NOT NULL,
    snapshot JSONB NOT NULL,
    generation BIGINT NOT NULL DEFAULT 0,
    CHECK ((conversation_id IS NOT NULL AND task_id IS NULL AND exploration_id IS NULL AND intent_id IS NULL)
        OR (conversation_id IS NULL AND task_id IS NOT NULL AND exploration_id IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS idx_side_sessions_conv ON side_question_sessions(conversation_id);
CREATE INDEX IF NOT EXISTS idx_side_sessions_task ON side_question_sessions(task_id);
CREATE INDEX IF NOT EXISTS idx_side_sessions_exp ON side_question_sessions(exploration_id);
CREATE INDEX IF NOT EXISTS idx_side_sessions_intent ON side_question_sessions(intent_id);

CREATE TABLE IF NOT EXISTS side_question_requests (
    id TEXT PRIMARY KEY,
    ordinal BIGSERIAL UNIQUE,
    session_key TEXT NOT NULL REFERENCES side_question_sessions(session_key) ON DELETE CASCADE,
    generation BIGINT NOT NULL,
    client_id TEXT NOT NULL,
    question TEXT NOT NULL,
    answer TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL CHECK(status IN ('running','completed','failed','cancelled','interrupted')),
    error TEXT NOT NULL DEFAULT '',
    model JSONB NOT NULL,
    snapshot_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    sequence BIGINT NOT NULL DEFAULT 0,
    usage JSONB NOT NULL DEFAULT '{}',
    UNIQUE(session_key,generation,client_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_side_request_running ON side_question_requests(session_key) WHERE status='running';
CREATE INDEX IF NOT EXISTS idx_side_requests_history ON side_question_requests(session_key,ordinal DESC);

-- Additive v3 archive fields; old archives restore these as empty objects.
ALTER TABLE side_question_sessions ADD COLUMN IF NOT EXISTS memory JSONB NOT NULL DEFAULT '{}';
ALTER TABLE side_question_requests ADD COLUMN IF NOT EXISTS context_info JSONB NOT NULL DEFAULT '{}';

-- =====================================================================
-- Asset intercept rules (global blocklist)
-- Separate from the §K command intercept (intercept_rules): intercept_rules matches the tool name / input
-- text, while this table matches the "target asset" — exact/fuzzy domain, IP, URL, and CIDR ranges.
-- Rules only; the actual matching/intercept logic is implemented elsewhere.
-- Seven kinds:
--   exact_domain / exact_ip / exact_url  -- exact match
--   fuzzy_domain / fuzzy_ip / fuzzy_url  -- fuzzy match
--   cidr                                 -- CIDR range
-- =====================================================================
CREATE TABLE IF NOT EXISTS asset_intercept_rules (
    id          BIGSERIAL PRIMARY KEY,
    enabled     BOOLEAN NOT NULL DEFAULT true,
    kind        TEXT NOT NULL CHECK (kind IN (
                    'exact_domain', 'exact_ip', 'exact_url',
                    'fuzzy_domain', 'fuzzy_ip', 'fuzzy_url',
                    'cidr')),
    pattern     TEXT NOT NULL,
    note        TEXT NOT NULL DEFAULT '',
    builtin     BOOLEAN NOT NULL DEFAULT false,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_asset_intercept_enabled ON asset_intercept_rules(enabled);
DROP TRIGGER IF EXISTS trg_asset_intercept_rules_upd ON asset_intercept_rules;
CREATE TRIGGER trg_asset_intercept_rules_upd BEFORE UPDATE ON asset_intercept_rules
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =====================================================================
-- Task-level asset intercept/allow rules
-- Isomorphic to the global asset_intercept_rules (kind/pattern/note/enabled) but linked by task_id and
-- cascade-deleted with the task; entered when the task is created, editable on the task detail page.
-- action: 'block' = block (no testing allowed)  'allow' = allow (whitelist).
-- Evaluation: match the intercept rules first (global UNION task block); a hit blocks. If nothing hit and
-- the task has enabled allow rules, one of them must match to let it through, otherwise testing is not allowed.
-- =====================================================================
CREATE TABLE IF NOT EXISTS task_intercept_rules (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    enabled     BOOLEAN NOT NULL DEFAULT true,
    action      TEXT NOT NULL DEFAULT 'block' CHECK (action IN ('block','allow')),
    kind        TEXT NOT NULL CHECK (kind IN (
                    'exact_domain', 'exact_ip', 'exact_url',
                    'fuzzy_domain', 'fuzzy_ip', 'fuzzy_url',
                    'cidr')),
    pattern     TEXT NOT NULL,
    note        TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_task_intercept_task ON task_intercept_rules(task_id);
-- Backfills older databases (an earlier session created this table without an action column): add the column
-- (with IF NOT EXISTS).
ALTER TABLE task_intercept_rules ADD COLUMN IF NOT EXISTS action TEXT NOT NULL DEFAULT 'block';
DROP TRIGGER IF EXISTS trg_task_intercept_rules_upd ON task_intercept_rules;
CREATE TRIGGER trg_task_intercept_rules_upd BEFORE UPDATE ON task_intercept_rules
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =====================================================================
-- M. Finding IM push
--
-- The three tables are deliberately separate; the point is **blast radius**: the transaction that writes a
-- finding (RecordFindingTx, holding the task row lock) may only do one blind INSERT — it reads no channel
-- table and runs none of the user's filter rules. Otherwise one misconfigured webhook filter would
-- pollute or abort the transaction and the finding would fail to save.
--
--   notification_channels   channel instance config (mutable, holds credentials, managed in the UI)
--   notification_events     event facts (blind-inserted inside the finding transaction, with a render snapshot)
--   notification_deliveries delivery jobs (produced by the out-of-transaction fan-out, carrying status/retry/batch)
-- =====================================================================

-- Channel instances: any number per kind (e.g. one DingTalk bot for the "on-call group" and another for the
-- "daily group"). kind values are whitelist-validated server-side, with no CHECK: same reasoning as
-- findings.status, and adding a channel later should not require a schema change.
CREATE TABLE IF NOT EXISTS notification_channels (
    id           BIGSERIAL PRIMARY KEY,
    name         TEXT NOT NULL,
    -- dingtalk / feishu / wecom / webhook / telegram / email
    kind         TEXT NOT NULL,
    enabled      BOOLEAN NOT NULL DEFAULT true,
    -- Credentials (stored in plaintext, masked when echoed by the UI; see maskChannelSecrets server-side).
    -- The six channels differ wildly, so a single JSONB plus strict Go-side validation per kind avoids a
    -- pile of NULL columns per channel:
    --   dingtalk {webhook,secret}
    --   feishu   {webhook,secret}
    --   wecom    {webhook}
    --   webhook  {url,method,content_type,headers{},body_template}
    --   telegram {bot_token,chat_id,base_url}
    --   email    {host,port,username,password,from,to[],tls}
    config       JSONB NOT NULL DEFAULT '{}',
    -- Push timing: realtime pushes on a hit / digest joins a batch and is summarized into one message per
    -- global period.
    mode         TEXT NOT NULL DEFAULT 'realtime',
    -- Filter conditions; every field is optional (absent = no filtering):
    --   min_severity       ''|low|medium|high|critical
    --   task_ids/asset_ids: empty array = unrestricted; non-empty requires a non-empty intersection
    --   vulnclass_include/exclude: keyword arrays (case-insensitive substrings); empty include = accept all
    --   on_status_change   bool, meaningful in realtime mode only
    filter       JSONB NOT NULL DEFAULT '{}',
    -- Delivery cap per minute; 0 = no rate limit. The default of 20 matches the official DingTalk/WeCom
    -- hard limits. Over the cap nothing is lost; delivery is just deferred to the next tick.
    rate_per_min INTEGER NOT NULL DEFAULT 20,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
DROP TRIGGER IF EXISTS trg_notification_channels_upd ON notification_channels;
CREATE TRIGGER trg_notification_channels_upd BEFORE UPDATE ON notification_channels
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- Event facts. Written by RecordFindingTx / the status-change transaction **in the same transaction**,
-- guaranteeing "finding saved" and "push job exists" are atomically consistent — no window where the
-- commit succeeds but nothing was queued and the message is lost forever. snapshot is deliberately
-- redundant: a finding is later renamed/re-rated/re-statused, and the pushed content should reflect "as it
-- was at the time", and fan-out and rendering need not re-query findings/tasks/assets.
-- Events are not cascade-deleted when the finding is deleted: consistent with the findings table's
-- "independent retention while other rows are deleted" semantics.
CREATE TABLE IF NOT EXISTS notification_events (
    id         BIGSERIAL PRIMARY KEY,
    -- finding_created | finding_status_changed | program_assets_added | program_new | program_reopened
    kind       TEXT NOT NULL,
    -- 0 for the program_* kinds, which have no finding
    finding_id BIGINT NOT NULL,
    snapshot   JSONB NOT NULL,
    -- fan-out idempotency marker: the dispatcher picks undispatched events by this column and sets it true
    -- when done. A column rather than row deletion, so delivery history can still trace back to the event.
    fanned_out BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_notification_events_pending
    ON notification_events(id) WHERE NOT fanned_out;
-- Idempotency for events a poller can produce twice (bounty program alerts): a retried poll inserts the
-- same key and the unique index turns the second insert into a no-op, so nothing is notified twice. NULL
-- means no dedupe, which is every finding event.
ALTER TABLE notification_events ADD COLUMN IF NOT EXISTS dedupe_key TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS uq_notification_events_dedupe
    ON notification_events(dedupe_key) WHERE dedupe_key IS NOT NULL;

-- Delivery jobs: one event × one enabled channel = one row. The fan-out runs outside the transaction, so a
-- channel enabled later does not get backfill history (consistent with agent_triggers' "a late-enabled
-- trigger gets no history", avoiding a one-shot flood of backlog when a channel is enabled).
-- channel_id cascades on delete: once the channel config is gone, its delivery history is meaningless.
CREATE TABLE IF NOT EXISTS notification_deliveries (
    id          BIGSERIAL PRIMARY KEY,
    event_id    BIGINT NOT NULL REFERENCES notification_events(id) ON DELETE CASCADE,
    channel_id  BIGINT NOT NULL REFERENCES notification_channels(id) ON DELETE CASCADE,
    -- pending to send / sending (claimed by a dispatcher, lease not expired) / sent / failed (retries
    -- exhausted or permanent failure, can be resent manually) / skipped (channel disabled or batch
    -- cancelled). No CHECK on the values, same reasoning as findings.status: whitelist-validated
    -- server-side.
    state       TEXT NOT NULL DEFAULT 'pending',
    attempts    INTEGER NOT NULL DEFAULT 0,
    -- Doubles as "next claimable time" and "lease expiry time": claiming pushes it into the future, which is
    -- the lease, so "lease not expired" and "retry time not reached" share one condition and no separate
    -- lease_until column is needed. A sending row left by a process crash is reclaimed next round when
    -- the lease expires.
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_error  TEXT NOT NULL DEFAULT '',
    -- Shared by the whole batch in digest mode; always NULL for realtime. The whole batch is rendered into one
    -- message and then set to sent together.
    batch_id    BIGINT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    sent_at     TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_notification_deliveries_due
    ON notification_deliveries(next_attempt_at) WHERE state='pending';
CREATE INDEX IF NOT EXISTS idx_notification_deliveries_history
    ON notification_deliveries(id DESC);
CREATE INDEX IF NOT EXISTS idx_notification_deliveries_batch
    ON notification_deliveries(batch_id) WHERE batch_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_notification_deliveries_channel
    ON notification_deliveries(channel_id, id DESC);

-- =====================================================================
-- G. Bounty program layer: platform programs, scope, history, stats
--
-- Programs are read from researcher platforms (HackerOne first) by
-- server/programpoll.go. Every poll compares what the platform lists now with
-- what this table already holds, records the difference in program_events, and
-- keeps program_scope rows so the hunt board can rank fresh attack surface.
-- =====================================================================

CREATE TABLE IF NOT EXISTS bounty_programs (
    id                   BIGSERIAL PRIMARY KEY,
    platform             TEXT NOT NULL,
    handle               TEXT NOT NULL,
    external_id          TEXT,
    name                 TEXT NOT NULL,
    state                TEXT NOT NULL DEFAULT '',
    submission_state     TEXT NOT NULL DEFAULT '',
    offers_bounties      BOOLEAN NOT NULL DEFAULT false,
    open_scope           BOOLEAN NOT NULL DEFAULT false,
    -- private/invited are recorded when a platform exposes that state; the HackerOne
    -- hacker API does not list pending invitations, so both usually stay false there.
    private              BOOLEAN NOT NULL DEFAULT false,
    invited              BOOLEAN NOT NULL DEFAULT false,
    started_accepting_at TIMESTAMPTZ,
    policy               TEXT NOT NULL DEFAULT '',
    policy_hash          TEXT NOT NULL DEFAULT '',
    bounty_table         JSONB,
    -- latest public stats snapshot (programs.ProgramStats) and when it was read
    stats                JSONB,
    stats_captured_at    TIMESTAMPTZ,
    -- HuntScore (0..100) plus the factor breakdown it was computed from
    huntscore            INTEGER,
    huntscore_factors    JSONB,
    -- set when the operator links a program to a company; scope import is explicit
    company_id           BIGINT REFERENCES companies(id) ON DELETE SET NULL,
    first_seen_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    scopes_synced_at     TIMESTAMPTZ,
    last_change_at       TIMESTAMPTZ,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_bounty_programs_platform_handle UNIQUE (platform, handle)
);
CREATE INDEX IF NOT EXISTS idx_bounty_programs_platform ON bounty_programs(platform);
CREATE INDEX IF NOT EXISTS idx_bounty_programs_company ON bounty_programs(company_id) WHERE company_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_bounty_programs_change ON bounty_programs(last_change_at DESC NULLS LAST);
CREATE INDEX IF NOT EXISTS idx_bounty_programs_score ON bounty_programs(huntscore DESC NULLS LAST);
DROP TRIGGER IF EXISTS trg_bounty_programs_upd ON bounty_programs;
CREATE TRIGGER trg_bounty_programs_upd BEFORE UPDATE ON bounty_programs
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS program_scope (
    id                      BIGSERIAL PRIMARY KEY,
    program_id              BIGINT NOT NULL REFERENCES bounty_programs(id) ON DELETE CASCADE,
    external_id             TEXT,
    asset_type              TEXT NOT NULL,
    identifier              TEXT NOT NULL,
    eligible_for_bounty     BOOLEAN NOT NULL DEFAULT false,
    eligible_for_submission BOOLEAN NOT NULL DEFAULT false,
    max_severity            TEXT NOT NULL DEFAULT '',
    instruction             TEXT NOT NULL DEFAULT '',
    platform_created_at     TIMESTAMPTZ,
    platform_updated_at     TIMESTAMPTZ,
    -- first_seen_at drives the fresh-scope ranking; it is reset when an entry that
    -- was removed from the listing comes back.
    first_seen_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    removed_at              TIMESTAMPTZ,
    CONSTRAINT uq_program_scope_entry UNIQUE (program_id, asset_type, identifier)
);
CREATE INDEX IF NOT EXISTS idx_program_scope_active
    ON program_scope(program_id) WHERE removed_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_program_scope_fresh
    ON program_scope(first_seen_at DESC) WHERE removed_at IS NULL;

CREATE TABLE IF NOT EXISTS program_events (
    id          BIGSERIAL PRIMARY KEY,
    program_id  BIGINT NOT NULL REFERENCES bounty_programs(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL,
    summary     TEXT NOT NULL,
    payload     JSONB,
    -- Content hash of the event. A repeated poll that sees the same state can re-derive
    -- the same event, so the unique constraint makes history idempotent instead of the
    -- poller having to remember each event it wrote.
    dedupe      TEXT NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_program_event_dedupe UNIQUE (program_id, dedupe)
);
CREATE INDEX IF NOT EXISTS idx_program_events_program ON program_events(program_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_program_events_recent ON program_events(id DESC);

CREATE TABLE IF NOT EXISTS program_stats_history (
    id          BIGSERIAL PRIMARY KEY,
    program_id  BIGINT NOT NULL REFERENCES bounty_programs(id) ON DELETE CASCADE,
    captured_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    payload     JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_program_stats_history_program
    ON program_stats_history(program_id, captured_at DESC);

CREATE TABLE IF NOT EXISTS program_poll_state (
    platform              TEXT PRIMARY KEY,
    enabled               BOOLEAN NOT NULL DEFAULT true,
    poll_interval_seconds INTEGER NOT NULL DEFAULT 1200,
    -- username / account label is safe to show; the token lives in settings and is never echoed
    credential_hint       TEXT NOT NULL DEFAULT '',
    last_started_at       TIMESTAMPTZ,
    last_finished_at      TIMESTAMPTZ,
    last_ok               BOOLEAN,
    last_error            TEXT NOT NULL DEFAULT '',
    programs_seen         INTEGER NOT NULL DEFAULT 0,
    scopes_seen           INTEGER NOT NULL DEFAULT 0,
    changes_seen          INTEGER NOT NULL DEFAULT 0,
    next_poll_at          TIMESTAMPTZ
);

-- ---------------------------------------------------------------------
-- G2. Freshness model: when was an asset really added?
--
-- program_scope.first_seen_at records when THIS instance first read an entry. That
-- says nothing about when the platform added it: the first read of a program reports
-- its whole existing scope as "seen just now", which made every old asset look new.
-- added_at / added_source keep the two apart:
--   platform  the platform's own created_at (HackerOne gives one per asset)
--   launch    the program's launch date, for assets present on the first read of a
--             program whose platform gives no per-asset dates (HackenProof). A lower
--             bound on the true date, so it can only under-claim freshness
--   observed  this instance watched the asset appear on a later read (accurate to the
--             poll interval)
--   readded   an asset that left the listing and came back
--   baseline  present on the first read, age unknown: added_at stays NULL and the
--             asset is never reported as new
-- Everything that counts or lists "new" assets reads added_at, never first_seen_at.
-- ---------------------------------------------------------------------
ALTER TABLE program_scope ADD COLUMN IF NOT EXISTS added_at      TIMESTAMPTZ;
ALTER TABLE program_scope ADD COLUMN IF NOT EXISTS added_source  TEXT NOT NULL DEFAULT 'baseline';
-- Consecutive complete listings an active entry has been absent from. An entry is only
-- marked removed once it has been missing twice in a row, so one truncated or glitchy
-- read cannot produce a removal followed by a bogus "re-added".
ALTER TABLE program_scope ADD COLUMN IF NOT EXISTS missing_count INTEGER NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS idx_program_scope_added
    ON program_scope(added_at DESC) WHERE removed_at IS NULL AND added_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_program_scope_program_added
    ON program_scope(program_id, added_at DESC) WHERE removed_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_program_scope_removed
    ON program_scope(removed_at DESC) WHERE removed_at IS NOT NULL;

-- baseline = discovered while the platform was first being indexed. Such a program is
-- merely new TO THIS INSTANCE, not newly announced, so it is not counted or notified
-- as a new program. (started_accepting_at is the platform's launch date.)
ALTER TABLE bounty_programs ADD COLUMN IF NOT EXISTS baseline BOOLEAN NOT NULL DEFAULT false;
-- Set once the first complete program listing of a platform has been stored.
ALTER TABLE program_poll_state ADD COLUMN IF NOT EXISTS baselined_at TIMESTAMPTZ;
-- Freshness is bounded by how often a platform is polled; new rows start at 10 minutes.
ALTER TABLE program_poll_state ALTER COLUMN poll_interval_seconds SET DEFAULT 600;
-- When the source's credential expires (bugcrowd's session check returns
-- secondsRemaining). Nullable: not every platform reports one, and a session can
-- be revoked before it.
ALTER TABLE program_poll_state ADD COLUMN IF NOT EXISTS credential_expires_at TIMESTAMPTZ;
-- A program whose scope document is unavailable (terms-gated, moved shard, 404) is
-- skipped by the due query until this deadline passes, so a batch of unreadable
-- programs cannot starve the rest of the platform.
ALTER TABLE bounty_programs ADD COLUMN IF NOT EXISTS scope_error_until TIMESTAMPTZ;

-- A company carries the full record of each program linked to it: scope, policy and
-- the facts shown when a task is created. The existing company_scope flattening stays
-- for asset attribution; this is the readable snapshot.
CREATE TABLE IF NOT EXISTS company_programs (
    id            BIGSERIAL PRIMARY KEY,
    company_id    BIGINT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    program_id    BIGINT NOT NULL REFERENCES bounty_programs(id) ON DELETE CASCADE,
    platform      TEXT NOT NULL,
    handle        TEXT NOT NULL,
    name          TEXT NOT NULL DEFAULT '',
    url           TEXT NOT NULL DEFAULT '',
    policy        TEXT NOT NULL DEFAULT '',
    policy_hash   TEXT NOT NULL DEFAULT '',
    scope_hash    TEXT NOT NULL DEFAULT '',
    scope_total   INTEGER NOT NULL DEFAULT 0,
    linked_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    refreshed_at  TIMESTAMPTZ,
    CONSTRAINT uq_company_program UNIQUE (company_id, program_id)
);

CREATE TABLE IF NOT EXISTS company_program_scope (
    id                      BIGSERIAL PRIMARY KEY,
    company_program_id      BIGINT NOT NULL REFERENCES company_programs(id) ON DELETE CASCADE,
    asset_type              TEXT NOT NULL,
    identifier              TEXT NOT NULL,
    eligible_for_bounty     BOOLEAN NOT NULL DEFAULT false,
    eligible_for_submission BOOLEAN NOT NULL DEFAULT false,
    max_severity            TEXT NOT NULL DEFAULT '',
    instruction             TEXT NOT NULL DEFAULT '',
    CONSTRAINT uq_company_program_scope_entry UNIQUE (company_program_id, asset_type, identifier)
);
-- The unique constraint on (company_program_id, asset_type, identifier) already indexes the prefix.
DROP INDEX IF EXISTS idx_company_program_scope_cp;
-- A first scope read that comes back empty is not trusted: a platform glitch would
-- otherwise become the baseline, and the real list on the next read would be reported
-- as a flood of new assets. The baseline is taken after two consecutive empty reads.
ALTER TABLE bounty_programs ADD COLUMN IF NOT EXISTS scope_empty_reads INTEGER NOT NULL DEFAULT 0;
-- Baseline events (tracking started, scope baseline captured) anchor the history but are
-- not news: feeds and "changed" counts skip them.
ALTER TABLE program_events ADD COLUMN IF NOT EXISTS baseline BOOLEAN NOT NULL DEFAULT false;
CREATE INDEX IF NOT EXISTS idx_program_events_feed
    ON program_events(id DESC) WHERE NOT baseline;

-- Asset-level change log: every post-baseline add / re-add / removal / edit with the
-- attribute values around it. program_events keeps the per-poll summary for the
-- timeline; this table is the flat, queryable truth behind scope diffs, the
-- "what's new" feed and per-asset history. Baseline reads are not logged: the
-- program_scope rows themselves are the baseline.
CREATE TABLE IF NOT EXISTS program_scope_log (
    id           BIGSERIAL PRIMARY KEY,
    program_id   BIGINT NOT NULL REFERENCES bounty_programs(id) ON DELETE CASCADE,
    -- program_scope.id while that row exists; no FK so history outlives cleanup
    scope_id     BIGINT,
    asset_type   TEXT NOT NULL,
    identifier   TEXT NOT NULL,
    change       TEXT NOT NULL,
    occurred_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- the platform's own timestamp for the change when it gave one
    platform_at  TIMESTAMPTZ,
    -- {eligible_for_bounty, eligible_for_submission, max_severity, instruction}
    before_attrs JSONB,
    after_attrs  JSONB,
    -- edited only: [{field, from, to}]
    fields       JSONB,
    CONSTRAINT chk_program_scope_log_change CHECK (change IN ('added','readded','removed','edited'))
);
CREATE INDEX IF NOT EXISTS idx_program_scope_log_program ON program_scope_log(program_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_program_scope_log_time    ON program_scope_log(occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_program_scope_log_change  ON program_scope_log(change, occurred_at DESC);

-- LLM hunt board insights: one cached verdict per program, window and input state.
-- input_hash covers everything the model was shown (fresh assets, state, bounty table,
-- policy hash, score), so an unchanged program is never re-sent to the model and a
-- changed one is recognised as stale instead of silently showing an old verdict.
CREATE TABLE IF NOT EXISTS program_insights (
    id           BIGSERIAL PRIMARY KEY,
    program_id   BIGINT NOT NULL REFERENCES bounty_programs(id) ON DELETE CASCADE,
    window_days  INTEGER NOT NULL,
    input_hash   TEXT NOT NULL,
    model        TEXT NOT NULL DEFAULT '',
    profile_name TEXT NOT NULL DEFAULT '',
    -- model-assigned rank value 0..100 and the coarse verdict derived from it
    priority     INTEGER NOT NULL DEFAULT 0,
    verdict      TEXT NOT NULL DEFAULT '',
    -- {summary, reasons[], angles[], risks[], assets[{identifier, interest, note}]}
    payload      JSONB NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_program_insights_input UNIQUE (program_id, window_days, input_hash)
);
CREATE INDEX IF NOT EXISTS idx_program_insights_latest
    ON program_insights(program_id, window_days, id DESC);

-- Q. 审计哈希链 (audit hash chain)
-- =====================================================================
-- Every tool-call decision that reaches a terminal status (allowed, denied, or
-- an ask settled by a human, timeout or the fatigue guard) is also appended as
-- an immutable link here, hashed together with the link before it (see
-- db/audit_chain.go). Deliberately a separate table from intercept_pending:
-- those rows are legitimately deleted on task archival and deletion, so
-- chaining over them would make routine cleanup indistinguishable from
-- tampering. pending_id is informational and may point at a since-deleted row;
-- the chain still proves the decision happened.
--
-- Immutability is enforced by the database, not by convention: the triggers
-- below reject UPDATE, DELETE and TRUNCATE outright. VerifyAuditChain is the
-- second, independent layer, and still catches tampering if those triggers are
-- bypassed.
CREATE TABLE IF NOT EXISTS audit_chain_log (
    id              BIGSERIAL PRIMARY KEY,
    pending_id      BIGINT,
    task_id         TEXT,
    agent_name      TEXT NOT NULL DEFAULT '',
    tool_name       TEXT NOT NULL,
    input_digest    TEXT NOT NULL DEFAULT '',
    decision_source TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL,
    reason          TEXT NOT NULL DEFAULT '',
    prev_hash       TEXT NOT NULL,
    hash            TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_audit_chain_log_task ON audit_chain_log(task_id, id);
CREATE INDEX IF NOT EXISTS idx_audit_chain_log_pending ON audit_chain_log(pending_id);

-- No OLD/NEW reference: the same function backs the per-row trigger (UPDATE,
-- DELETE) and the per-statement one (TRUNCATE, which has neither row bound).
CREATE OR REPLACE FUNCTION audit_chain_log_immutable() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'audit_chain_log is append-only: % is not permitted', TG_OP;
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS trg_audit_chain_log_immutable ON audit_chain_log;
CREATE TRIGGER trg_audit_chain_log_immutable
    BEFORE UPDATE OR DELETE ON audit_chain_log
    FOR EACH ROW EXECUTE FUNCTION audit_chain_log_immutable();
DROP TRIGGER IF EXISTS trg_audit_chain_log_immutable_truncate ON audit_chain_log;
CREATE TRIGGER trg_audit_chain_log_immutable_truncate
    BEFORE TRUNCATE ON audit_chain_log
    FOR EACH STATEMENT EXECUTE FUNCTION audit_chain_log_immutable();

-- =====================================================================
-- R. MCP 服务端访问令牌 (inbound MCP access tokens)
-- =====================================================================
-- Tokens for the inbound MCP endpoint (POST /mcp), used by external agents.
-- Only the SHA-256 hash of a token is stored; the plaintext is returned once at
-- creation. A revoked token stays in the table so the UI can show its history.
CREATE TABLE IF NOT EXISTS mcp_tokens (
    id           BIGSERIAL PRIMARY KEY,
    name         TEXT NOT NULL,
    token_hash   TEXT NOT NULL UNIQUE,
    scopes       TEXT NOT NULL DEFAULT 'read',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used_at TIMESTAMPTZ,
    revoked_at   TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_mcp_tokens_active ON mcp_tokens(id DESC) WHERE revoked_at IS NULL;

-- Per-task egress proxy pool (comma separated); empty means the instance-wide
-- pool (OBSIDRA_HTTP_PROXIES) or direct.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS egress_proxies TEXT NOT NULL DEFAULT '';

-- Finding cases: findings that describe the same issue are linked to one case so
-- a task that reports the same bug three times counts once. The signature is
-- deterministic (class + normalised title), not a model judgment.
CREATE TABLE IF NOT EXISTS finding_cases (
    id         BIGSERIAL PRIMARY KEY,
    task_id    BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    vulnclass  TEXT NOT NULL DEFAULT '',
    signature  TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, signature)
);
CREATE TABLE IF NOT EXISTS finding_case_members (
    case_id    BIGINT NOT NULL REFERENCES finding_cases(id) ON DELETE CASCADE,
    finding_id BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    role       TEXT NOT NULL DEFAULT 'duplicate',
    PRIMARY KEY (case_id, finding_id)
);

-- Planner handoff: the last round's rationale, kept so the next round (and a
-- restarted planner, or a failover profile) starts from the same picture instead
-- of recomputing it.
CREATE TABLE IF NOT EXISTS planner_handoffs (
    exploration_id BIGINT PRIMARY KEY REFERENCES explorations(id) ON DELETE CASCADE,
    summary        TEXT NOT NULL,
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Settlement review: the deterministic state a task left behind, so a human can
-- tell "finished" from "gave up with work open" after the fact.
CREATE TABLE IF NOT EXISTS task_reviews (
    task_id             BIGINT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    status              TEXT NOT NULL,
    open_goals          INTEGER NOT NULL DEFAULT 0,
    met_goals           INTEGER NOT NULL DEFAULT 0,
    confirmed_facts     INTEGER NOT NULL DEFAULT 0,
    qualifying_findings INTEGER NOT NULL DEFAULT 0,
    false_positives     INTEGER NOT NULL DEFAULT 0,
    reviewed_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Task idle checkpoint: stop a task that has produced no qualifying finding for
-- this many seconds (0 = off). no_result_checked_at records the claim so a
-- restart cannot reopen a stopped task, and two coordinators cannot both stop it.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS no_result_seconds INTEGER NOT NULL DEFAULT 0;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS no_result_checked_at TIMESTAMPTZ;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS jump_host TEXT NOT NULL DEFAULT '';
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS jump_password_enc TEXT NOT NULL DEFAULT '';

-- =====================================================================
-- S. 目标证明 (goal proofs)
-- =====================================================================
-- One row per completion claim: which goal, which evidence, and sha256 digests
-- of both payloads at the moment of the claim. Verification recomputes the
-- digests, so editing either payload after the fact stops the proof from
-- verifying. Append-only: proofs are never updated or deleted.
CREATE TABLE IF NOT EXISTS goal_proofs (
    id               BIGSERIAL PRIMARY KEY,
    exploration_id   BIGINT NOT NULL,
    goal_node_id     BIGINT NOT NULL,
    evidence_node_id BIGINT NOT NULL,
    goal_digest      TEXT NOT NULL,
    evidence_digest  TEXT NOT NULL,
    reason           TEXT NOT NULL DEFAULT '',
    actor            TEXT NOT NULL DEFAULT '',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_goal_proofs_goal ON goal_proofs(exploration_id, goal_node_id, id DESC);

-- =====================================================================
-- T. OOB 协作平台 (out-of-band collaboration)
-- =====================================================================
-- Blind bug classes (SSRF, blind XXE, blind RCE, blind SQLi) cannot be
-- proven from the response alone: the proof is that the target made a
-- request back to us. A token is minted per task and handed to the model;
-- any request that arrives on the public callback path with that token is
-- recorded against the task, which is the evidence.
CREATE TABLE IF NOT EXISTS oob_tokens (
    token       TEXT PRIMARY KEY,
    task_id     BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    purpose     TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- expires_at NULL = the token lives as long as its task. Minting a token
    -- per attempt keeps one leaked URL from becoming a permanent oracle.
    expires_at  TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_oob_tokens_task ON oob_tokens(task_id, created_at DESC);

CREATE TABLE IF NOT EXISTS oob_hits (
    id          BIGSERIAL PRIMARY KEY,
    token       TEXT NOT NULL REFERENCES oob_tokens(token) ON DELETE CASCADE,
    task_id     BIGINT NOT NULL,
    proto       TEXT NOT NULL DEFAULT 'http',
    method      TEXT NOT NULL DEFAULT '',
    host        TEXT NOT NULL DEFAULT '',
    path        TEXT NOT NULL DEFAULT '',
    remote_addr TEXT NOT NULL DEFAULT '',
    user_agent  TEXT NOT NULL DEFAULT '',
    -- Headers are kept because they often carry the proof itself (a DNS
    -- resolver's Host, a proxy's Via, a framework's X-Powered-By).
    headers     JSONB NOT NULL DEFAULT '{}'::jsonb,
    body        TEXT NOT NULL DEFAULT '',
    received_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_oob_hits_task ON oob_hits(task_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_oob_hits_token ON oob_hits(token, id DESC);

-- Lease columns must also be added to databases created before them: the CREATE TABLE
-- above is IF NOT EXISTS, so editing it alone would never touch an existing table.
ALTER TABLE exploration_nodes ADD COLUMN IF NOT EXISTS claimed_at   TIMESTAMPTZ;
ALTER TABLE exploration_nodes ADD COLUMN IF NOT EXISTS heartbeat_at TIMESTAMPTZ;
-- Claim fencing token (v54): nullable, existing rows get NULL = no claim.
ALTER TABLE exploration_nodes ADD COLUMN IF NOT EXISTS unclaim_token TEXT;

-- Lease index: the reaper scans running intents by heartbeat age.
CREATE INDEX IF NOT EXISTS idx_exploration_nodes_intent_lease
    ON exploration_nodes(heartbeat_at) WHERE kind='intent' AND state='running';

-- Expected-value frontier ordering (intents only).
ALTER TABLE exploration_nodes ADD COLUMN IF NOT EXISTS ev_score DOUBLE PRECISION NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS idx_exploration_nodes_intent_ev
    ON exploration_nodes(exploration_id, ev_score DESC) WHERE kind='intent' AND state='open';

-- =====================================================================
-- U. 狩猎记忆 (hunt memory)
-- =====================================================================
-- What we already learned about a target, independent of any single task: which
-- technique worked on this host, and which directions were already exhausted. The
-- graph is per task, so without this every new task re-explores the same dead ends.
-- One row per (host, class, technique); counters accumulate across tasks.
CREATE TABLE IF NOT EXISTS hunt_memory (
    id            BIGSERIAL PRIMARY KEY,
    scope_host    TEXT NOT NULL,
    vuln_class    TEXT NOT NULL DEFAULT '',
    technique     TEXT NOT NULL DEFAULT '',
    attempts      INTEGER NOT NULL DEFAULT 0,
    successes     INTEGER NOT NULL DEFAULT 0,
    failures      INTEGER NOT NULL DEFAULT 0,
    last_outcome  TEXT NOT NULL DEFAULT '',
    last_note     TEXT NOT NULL DEFAULT '',
    last_task_id  BIGINT,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_hunt_memory_key ON hunt_memory(scope_host, vuln_class, technique);
CREATE INDEX IF NOT EXISTS idx_hunt_memory_host ON hunt_memory(scope_host, updated_at DESC);
-- Technique cluster: the approach a row's raw technique string represents, derived in Go
-- (db.TechniqueCluster). Existing rows get '' here and are backfilled once by the migration,
-- because the mapping cannot be expressed in SQL.
ALTER TABLE hunt_memory ADD COLUMN IF NOT EXISTS technique_cluster TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_hunt_memory_cluster ON hunt_memory(scope_host, technique_cluster, updated_at DESC);

-- Program/app-family research state carried across tasks/runs. Keyed by a
-- generic program identity plus app fingerprint (never a randomized hostname),
-- with a target_revision guard so stale state is revalidated.
CREATE TABLE IF NOT EXISTS app_research_states (
    app_key      TEXT PRIMARY KEY,
    state        JSONB NOT NULL DEFAULT '{}'::jsonb,
    last_task_id BIGINT REFERENCES tasks(id) ON DELETE SET NULL,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_app_research_states_updated ON app_research_states(updated_at DESC);

-- One row per exploration: the cross-process single-writer marker for goal seeding.
CREATE TABLE IF NOT EXISTS goal_seeding (
    exploration_id BIGINT PRIMARY KEY,
    seeded_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);


-- RSI lesson library. A lesson exists only with a cue, an action, and at least
-- one live evidence row. Deterministic extraction; no model edits prompts.
CREATE TABLE IF NOT EXISTS rsi_lessons (
    id          BIGSERIAL PRIMARY KEY,
    dedupe_key  TEXT NOT NULL UNIQUE,
    kind        TEXT NOT NULL CHECK (kind IN ('positive','negative','caution')),
    cue         TEXT NOT NULL,
    action      TEXT NOT NULL,
    category_id BIGINT REFERENCES task_categories(id) ON DELETE SET NULL,
    company_id  BIGINT REFERENCES companies(id) ON DELETE SET NULL,
    status      TEXT NOT NULL DEFAULT 'candidate'
                CHECK (status IN ('candidate','adopted','retired')),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Feedback baseline is separate from updated_at: extraction upserts and
    -- retirement advance updated_at for recency, but only an operator restore
    -- resets which outcomes count toward auto-retirement and effectiveness.
    feedback_baseline_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_rsi_lessons_scope ON rsi_lessons(company_id, category_id, status);
CREATE INDEX IF NOT EXISTS idx_rsi_lessons_kind  ON rsi_lessons(kind, updated_at DESC);

CREATE TABLE IF NOT EXISTS rsi_lesson_evidence (
    id           BIGSERIAL PRIMARY KEY,
    lesson_id    BIGINT NOT NULL REFERENCES rsi_lessons(id) ON DELETE CASCADE,
    source_kind  TEXT NOT NULL,
    source_id    BIGINT NOT NULL,
    detail       TEXT NOT NULL DEFAULT '',
    withdrawn_at TIMESTAMPTZ
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_rsi_lesson_evidence_live
    ON rsi_lesson_evidence(lesson_id, source_kind, source_id)
    WHERE withdrawn_at IS NULL;

CREATE TABLE IF NOT EXISTS rsi_lesson_usage (
    lesson_id BIGINT NOT NULL REFERENCES rsi_lessons(id) ON DELETE CASCADE,
    task_id   BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    mode      TEXT NOT NULL CHECK (mode IN ('shadow','inject')),
    shown_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (lesson_id, task_id, mode)
);

-- Dreamer memory consolidation (P1-16 port from ARTEX). Display-only candidate
-- batches are deliberately separate from exploration_nodes: saving a batch must
-- not enter graph_overview, list_facts or planner triggers. Publication (the
-- server background pass) promotes candidates into the graph and routes
-- advice through the RSI lesson admission above.
CREATE TABLE IF NOT EXISTS task_dreamer_batches (
    id BIGSERIAL PRIMARY KEY,
    task_id BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    input_hash TEXT NOT NULL CHECK (input_hash ~ '^[0-9a-f]{64}$'),
    payload JSON NOT NULL CHECK (json_typeof(payload) = 'object'),
    record_ids BIGINT[],
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, input_hash)
);
CREATE INDEX IF NOT EXISTS task_dreamer_batches_page ON task_dreamer_batches(task_id, id DESC);

-- Per-task enable (default on), lease fencing and budget for background dreamer passes.
-- revision fences publications across settings/lifecycle changes; the lease
-- token + expiry fence concurrent servers; passes_today (charged at claim)
-- bounds the daily budget even if the process crashes mid-pass.
CREATE TABLE IF NOT EXISTS task_dreamer_state (
    task_id BIGINT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    enabled BOOLEAN NOT NULL DEFAULT true,
    revision BIGINT NOT NULL DEFAULT 1,
    cursor_id BIGINT NOT NULL DEFAULT 0,
    lease_token TEXT NOT NULL DEFAULT '',
    lease_until TIMESTAMPTZ,
    next_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    budget_day DATE NOT NULL DEFAULT CURRENT_DATE,
    passes_today INTEGER NOT NULL DEFAULT 0,
    input_tokens BIGINT NOT NULL DEFAULT 0,
    output_tokens BIGINT NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    last_run_at TIMESTAMPTZ
);

ALTER TABLE task_dreamer_state ALTER COLUMN enabled SET DEFAULT true;

-- Sequence IDs are not commit ordered. Track consumed records individually so
-- an earlier ID committed late is still eligible for a later pass.
CREATE TABLE IF NOT EXISTS task_dreamer_activity (
    task_id BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    activity_id BIGINT NOT NULL,
    PRIMARY KEY(task_id, activity_id)
);

-- Record the transition in the same transaction as the task update. A remote
-- reader can miss a short pause entirely between two status checks.
CREATE OR REPLACE FUNCTION invalidate_dreamer_lease() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    UPDATE task_dreamer_state
    SET revision = revision + 1, lease_token = '', lease_until = NULL
    WHERE task_id = NEW.id AND enabled;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS invalidate_dreamer_lease ON tasks;
CREATE TRIGGER invalidate_dreamer_lease
AFTER UPDATE OF paused, queued, status, deleted_at, archived_at ON tasks
FOR EACH ROW WHEN (
    OLD.status NOT IN ('done','failed','timeout') AND NOT OLD.paused AND NOT OLD.queued
    AND OLD.deleted_at IS NULL AND OLD.archived_at IS NULL
    AND (NEW.paused OR NEW.queued OR NEW.status IN ('done','failed','timeout')
         OR NEW.deleted_at IS NOT NULL OR NEW.archived_at IS NOT NULL)
)
EXECUTE FUNCTION invalidate_dreamer_lease();


-- Machine-checked finding verification (POE L3+ and verbatim evidence quotes).
ALTER TABLE findings ADD COLUMN IF NOT EXISTS verification_status TEXT NOT NULL DEFAULT 'unverified';
ALTER TABLE findings ALTER COLUMN verification_status SET DEFAULT 'unverified';
UPDATE findings SET verification_status='unverified' WHERE verification_status='';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS poe_level INTEGER NOT NULL DEFAULT 0;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS verification_note TEXT NOT NULL DEFAULT '';

-- Optional S3 copy of a cold task package; the local archive_path stays the fallback.
ALTER TABLE task_archives ADD COLUMN IF NOT EXISTS archive_uri TEXT NOT NULL DEFAULT '';


-- Post-triage escalation attempts, keyed by the standalone finding row.
CREATE TABLE IF NOT EXISTS finding_escalations (
    finding_id     BIGINT PRIMARY KEY REFERENCES findings(id) ON DELETE CASCADE,
    status         TEXT NOT NULL DEFAULT 'not_evaluated'
                   CHECK (status IN ('not_evaluated','candidate','running','escalated','not_escalatable','needs_evidence')),
    hypothesis     TEXT NOT NULL DEFAULT '',
    parent_finding BIGINT REFERENCES findings(id) ON DELETE SET NULL,
    from_severity  TEXT NOT NULL DEFAULT '',
    report_version BIGINT NOT NULL DEFAULT 0,
    model          TEXT NOT NULL DEFAULT '',
    prompt_version TEXT NOT NULL DEFAULT '',
    evidence       TEXT NOT NULL DEFAULT '',
    result         TEXT NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_finding_escalations_status ON finding_escalations(status, updated_at DESC);
-- The worker records a chain proposal; only the triager's confirmation applies it to
-- the canonical finding. Before this split, an escalated proposal immediately rewrote
-- the finding's severity/report (task 472: a low username-enumeration finding showed
-- critical for 20 minutes before any triager verification).
ALTER TABLE finding_escalations ADD COLUMN IF NOT EXISTS proposed_severity TEXT NOT NULL DEFAULT '';
ALTER TABLE finding_escalations ADD COLUMN IF NOT EXISTS proposed_report   TEXT NOT NULL DEFAULT '';

-- Triage verdict provenance. acceptance_reason is prose that used to carry the missing-evidence
-- list glued onto it ("...\n\nMissing evidence:\n- ..."), so the UI had to string-parse a column
-- that was also the verdict text, and an operator status flip left no actor/time at all. These
-- columns make the verdict structured and auditable: the missing items as a JSON array, and who
-- set the current verdict plus when.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS missing_evidence JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS triage_actor     TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS triage_at        TIMESTAMPTZ;

-- =====================================================================
-- M. Canonical Attack-Surface, Auth-Matrix & Hypothesis Ledger (v41)
-- =====================================================================

-- 1. Authoritative Route Denominator
CREATE TABLE IF NOT EXISTS canonical_routes (
    id                 BIGSERIAL PRIMARY KEY,
    task_id            BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    asset_id           BIGINT REFERENCES assets(id) ON DELETE SET NULL,
    authority          TEXT NOT NULL,
    method             TEXT NOT NULL,
    path_template      TEXT NOT NULL,
    content_type       TEXT NOT NULL DEFAULT '',
    auth_scheme        TEXT NOT NULL DEFAULT 'unknown'
                       CHECK (auth_scheme IN ('unknown','none','cookie','bearer','basic','api_key','custom','multi')),
    provenance_sources JSONB NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(provenance_sources) = 'array'),
    first_exchange_id  TEXT NOT NULL DEFAULT '',
    seen_count         BIGINT NOT NULL DEFAULT 1 CHECK (seen_count > 0),
    first_seen_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, authority, method, path_template)
);
CREATE INDEX IF NOT EXISTS idx_canonical_routes_task ON canonical_routes(task_id, last_seen_at DESC);

-- 2. Authoritative Input Vector Denominator (All 9 Locations)
CREATE TABLE IF NOT EXISTS canonical_inputs (
    id               BIGSERIAL PRIMARY KEY,
    task_id          BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    route_id         BIGINT NOT NULL REFERENCES canonical_routes(id) ON DELETE CASCADE,
    location         TEXT NOT NULL
                     CHECK (location IN ('path','query','header','cookie','json_path','form','multipart','graphql_arg','xml_path')),
    param_name       TEXT NOT NULL,
    inferred_type    TEXT NOT NULL DEFAULT 'string'
                     CHECK (inferred_type IN ('string','int','uuid','float','bool','json','jwt','file','unknown')),
    is_object_id     BOOLEAN NOT NULL DEFAULT false,
    is_state_token   BOOLEAN NOT NULL DEFAULT false,
    sample_hashes    TEXT[] NOT NULL DEFAULT '{}',
    tested_classes   TEXT[] NOT NULL DEFAULT '{}',
    first_seen_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (route_id, location, param_name)
);
CREATE INDEX IF NOT EXISTS idx_canonical_inputs_task ON canonical_inputs(task_id, route_id);

-- 3. First-Class Principals (Roles x Tenants x Live Session Status)
CREATE TABLE IF NOT EXISTS test_principals (
    id               BIGSERIAL PRIMARY KEY,
    task_id          BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    vault_account_id TEXT NOT NULL DEFAULT '',
    vault_account_ref TEXT NOT NULL DEFAULT '',
    role_label       TEXT NOT NULL,
    tenant_label     TEXT NOT NULL DEFAULT 'default',
    privilege_rank   INT NOT NULL DEFAULT 10,
    auth_headers     JSONB NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(auth_headers) = 'object'),
    session_status   TEXT NOT NULL DEFAULT 'active'
                     CHECK (session_status IN ('active','expired','unverified','blocked')),
    last_verified_at TIMESTAMPTZ,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, tenant_label, role_label, vault_account_id)
);
ALTER TABLE test_principals ADD COLUMN IF NOT EXISTS vault_account_ref TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_test_principals_task ON test_principals(task_id, session_status);

-- 4. Object Ownership & Workflow State Registry
CREATE TABLE IF NOT EXISTS observed_objects (
    id                 BIGSERIAL PRIMARY KEY,
    task_id            BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    object_type        TEXT NOT NULL,
    object_identifier  TEXT NOT NULL,
    owner_principal_id BIGINT REFERENCES test_principals(id) ON DELETE SET NULL,
    tenant_label       TEXT NOT NULL DEFAULT 'default',
    source_route_id    BIGINT REFERENCES canonical_routes(id) ON DELETE SET NULL,
    source_exchange_id TEXT NOT NULL DEFAULT '',
    workflow_state     TEXT NOT NULL DEFAULT 'created',
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, object_type, object_identifier)
);
CREATE INDEX IF NOT EXISTS idx_observed_objects_task ON observed_objects(task_id, object_type);

-- 5. Deterministic Differential Authorization Matrix (Route x Object x Actor x Relation)
CREATE TABLE IF NOT EXISTS auth_matrix_cells (
    id                   BIGSERIAL PRIMARY KEY,
    task_id              BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    route_id             BIGINT NOT NULL REFERENCES canonical_routes(id) ON DELETE CASCADE,
    object_id            BIGINT REFERENCES observed_objects(id) ON DELETE CASCADE,
    actor_principal_id   BIGINT REFERENCES test_principals(id) ON DELETE CASCADE,
    relation             TEXT NOT NULL
                         CHECK (relation IN ('owner','same_tenant_peer','cross_tenant','lower_role','higher_role','unauthenticated')),
    baseline_exchange_id TEXT NOT NULL DEFAULT '',
    probe_exchange_id    TEXT NOT NULL DEFAULT '',
    probe_status         INT NOT NULL DEFAULT 0,
    similarity_score     DOUBLE PRECISION,
    verdict              TEXT NOT NULL DEFAULT 'untested'
                         CHECK (verdict IN ('untested','enforced','anomaly_candidate','confirmed_bypass','blocked_env')),
    intent_id            BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_auth_matrix_cells_identity
    ON auth_matrix_cells(route_id, COALESCE(object_id, 0), COALESCE(actor_principal_id, 0), relation);
CREATE INDEX IF NOT EXISTS idx_auth_matrix_cells_task_verdict ON auth_matrix_cells(task_id, verdict);

-- 6. Durable Hypothesis & Multi-Intent Chain Ledger
CREATE TABLE IF NOT EXISTS hypotheses (
    id                       BIGSERIAL PRIMARY KEY,
    task_id                  BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    exploration_id           BIGINT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
    parent_intent_id         BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    claimed_intent_id        BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    route_id                 BIGINT REFERENCES canonical_routes(id) ON DELETE SET NULL,
    input_id                 BIGINT REFERENCES canonical_inputs(id) ON DELETE SET NULL,
    matrix_cell_id           BIGINT REFERENCES auth_matrix_cells(id) ON DELETE SET NULL,
    vuln_class               TEXT NOT NULL,
    precondition_exchange_id TEXT NOT NULL DEFAULT '',
    required_principals      BIGINT[] NOT NULL DEFAULT '{}',
    claim_summary            TEXT NOT NULL,
    confidence               DOUBLE PRECISION NOT NULL DEFAULT 0.5 CHECK (confidence >= 0 AND confidence <= 1),
    state                    TEXT NOT NULL DEFAULT 'proposed'
                             CHECK (state IN ('proposed','queued','testing','confirmed','refuted','blocked')),
    terminal_cause           TEXT NOT NULL DEFAULT ''
                             CHECK (terminal_cause IN ('','clean_negative','waf_filtered','auth_expired','rate_limited','tool_error','budget_exhausted','finding_filed')),
    close_reason             TEXT NOT NULL DEFAULT '',
    new_evidence             TEXT NOT NULL DEFAULT '',
    reopen_reason            TEXT NOT NULL DEFAULT '',
    created_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at               TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_hypotheses_task_state ON hypotheses(task_id, state, confidence DESC);
DROP TRIGGER IF EXISTS trg_hypotheses_upd ON hypotheses;
CREATE TRIGGER trg_hypotheses_upd BEFORE UPDATE ON hypotheses
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =====================================================================
-- P. Coverage Ledger & Per-Task Credentials (v42)
-- =====================================================================
CREATE TABLE IF NOT EXISTS task_credentials (
    id         BIGSERIAL PRIMARY KEY,
    task_id    BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    domain     TEXT NOT NULL,
    username   TEXT NOT NULL,
    password   TEXT NOT NULL DEFAULT '',
    source     TEXT NOT NULL DEFAULT 'user' CHECK (source IN ('user','agent')),
    note       TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, domain, username)
);

CREATE TABLE IF NOT EXISTS coverage_ledger (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    surface     TEXT NOT NULL,
    risk_area   TEXT NOT NULL,
    outcome     TEXT NOT NULL
                CHECK (outcome IN ('reported','no_issue_found','ruled_out','not_applicable','needs_follow_up')),
    evidence    TEXT NOT NULL DEFAULT '',
    reason      TEXT NOT NULL DEFAULT '',
    worker      TEXT NOT NULL DEFAULT '',
    intent_id   BIGINT,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, surface, risk_area)
);

CREATE TABLE IF NOT EXISTS coverage_ledger_history (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    surface     TEXT NOT NULL,
    risk_area   TEXT NOT NULL,
    outcome     TEXT NOT NULL,
    evidence    TEXT NOT NULL DEFAULT '',
    reason      TEXT NOT NULL DEFAULT '',
    worker      TEXT NOT NULL DEFAULT '',
    intent_id   BIGINT,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_coverage_ledger_history_task ON coverage_ledger_history(task_id, id);

ALTER TABLE tasks ADD COLUMN IF NOT EXISTS end_reason TEXT NOT NULL DEFAULT '';


-- 43: identities the engine itself minted on a target (accounts, centres, tenants), so a
-- self-poisoned existence oracle ("409 email_taken") is never mistaken for a seeded
-- tenant. Fed from captured traffic (POST /accounts|/signup|/centres 201) and from the
-- test-account vault, never from model prose.
CREATE TABLE IF NOT EXISTS target_identities (
    id            BIGSERIAL PRIMARY KEY,
    task_id       BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    kind          TEXT NOT NULL DEFAULT 'account' CHECK (kind IN ('account','centre','tenant')),
    identifier    TEXT NOT NULL,
    host          TEXT NOT NULL DEFAULT '',
    source        TEXT NOT NULL DEFAULT 'traffic' CHECK (source IN ('traffic','agent','vault')),
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, kind, identifier)
);
CREATE INDEX IF NOT EXISTS idx_target_identities_task ON target_identities(task_id, kind);

-- 44: capability gates the target named in its own 401/403 bodies (registrar_only,
-- org_admin_required, plan_required...) and pre-existing principals proven by existence
-- oracles. Generic bug-bounty provenance: which capability a route demands, which
-- principal the target named, and which accounts existed before this run minted any.
CREATE TABLE IF NOT EXISTS capability_gates (
    id            BIGSERIAL PRIMARY KEY,
    task_id       BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    host          TEXT NOT NULL,
    method        TEXT NOT NULL DEFAULT 'GET',
    url_template  TEXT NOT NULL,
    gate_code     TEXT NOT NULL,
    principal     TEXT NOT NULL DEFAULT '',
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    seen_count    BIGINT NOT NULL DEFAULT 1,
    UNIQUE (task_id, host, method, url_template, gate_code)
);
CREATE INDEX IF NOT EXISTS idx_capability_gates_task ON capability_gates(task_id, gate_code);

CREATE TABLE IF NOT EXISTS seeded_principals (
    id            BIGSERIAL PRIMARY KEY,
    task_id       BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    host          TEXT NOT NULL,
    identifier    TEXT NOT NULL,
    oracle_code   TEXT NOT NULL DEFAULT 'email_taken',
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, host, identifier)
);
CREATE INDEX IF NOT EXISTS idx_seeded_principals_task ON seeded_principals(task_id);

-- =====================================================================
-- Q. Hypothesis close/reopen lifecycle (v45)
-- =====================================================================
-- The add_intent guard and the planner's upsert_hypothesis live on the
-- hypotheses table (the node-ledger write path is removed): closing records
-- why, reopening records what changed. Free text; the structured terminal
-- cause stays in terminal_cause.
ALTER TABLE hypotheses ADD COLUMN IF NOT EXISTS close_reason  TEXT NOT NULL DEFAULT '';
ALTER TABLE hypotheses ADD COLUMN IF NOT EXISTS new_evidence  TEXT NOT NULL DEFAULT '';
ALTER TABLE hypotheses ADD COLUMN IF NOT EXISTS reopen_reason TEXT NOT NULL DEFAULT '';

-- =====================================================================
-- R. Factory Telemetry, Evidence-Gated Expiring Memory & Cold Reviews (v46)
-- =====================================================================
ALTER TABLE task_reviews ADD COLUMN IF NOT EXISTS factory_metrics JSONB NOT NULL DEFAULT '{}'::jsonb;

-- Single-line target learnings admitted strictly with recorded traffic evidence
-- and an explicit machine-checkable death condition so stale/contradicted memory expires.
CREATE TABLE IF NOT EXISTS target_learnings (
    id                     BIGSERIAL PRIMARY KEY,
    task_id                BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    host                   TEXT NOT NULL,
    kind                   TEXT NOT NULL CHECK (kind IN ('fact','setup_recipe','tried_dead_end','proven_primitive')),
    line                   TEXT NOT NULL,
    evidence_exchange_id   TEXT NOT NULL,
    control_exchange_id    TEXT NOT NULL DEFAULT '',
    death_condition        JSONB NOT NULL DEFAULT '{}'::jsonb,
    status                 TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','expired')),
    expired_reason         TEXT NOT NULL DEFAULT '',
    expired_by_exchange_id TEXT NOT NULL DEFAULT '',
    created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    expired_at             TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_target_learnings_active ON target_learnings(task_id, host, status, id DESC);

-- Independent cold-reader verdicts (cold_triager, cold_owner, clean_replay) with
-- zero write access to the finding report body so reviewers never rewrite reports.
CREATE TABLE IF NOT EXISTS finding_cold_reviews (
    id           BIGSERIAL PRIMARY KEY,
    finding_id   BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    role         TEXT NOT NULL CHECK (role IN ('cold_triager','cold_owner','clean_replay')),
    verdict      TEXT NOT NULL,
    confidence   TEXT NOT NULL DEFAULT 'medium',
    duplicate_of BIGINT,
    summary      TEXT NOT NULL DEFAULT '',
    details      JSONB NOT NULL DEFAULT '{}'::jsonb,
    model        TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_finding_cold_reviews_finding ON finding_cold_reviews(finding_id, role, id DESC);

-- =====================================================================
-- S47. Integrity constraints, pg_trgm indexes & provenance fixes (v47, DB-2/5/6/14/19/20/21)
-- =====================================================================
-- Every constraint below is preceded by a pre-clean of rows that would
-- violate it (DB-6: adding a unique index/constraint on dirty data bricks
-- the startup retry loop). All statements are idempotent (DROP CONSTRAINT
-- IF EXISTS + ADD, CREATE ... IF NOT EXISTS) so a crashed/retried migration
-- converges. Constraint creation runs under the migration lock_timeout.

-- DB-14: trigram indexes for the ILIKE-heavy search paths (assets DSL,
-- findings queue, bounty program search). pg_trgm is a trusted extension
-- (PG13+): the database owner can create it without superuser.
CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE INDEX IF NOT EXISTS idx_assets_domain_trgm ON assets USING gin (domain gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_assets_url_trgm ON assets USING gin (url gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_assets_app_name_trgm ON assets USING gin (app_name gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_assets_page_title_trgm ON assets USING gin (page_title gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_findings_name_trgm ON findings USING gin (name gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_findings_summary_trgm ON findings USING gin (summary gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_findings_vulnclass_trgm ON findings USING gin (vulnclass gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_bounty_programs_name_trgm ON bounty_programs USING gin (name gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_bounty_programs_handle_trgm ON bounty_programs USING gin (handle gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_tasks_description_trgm ON tasks USING gin (description gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_task_archives_name_trgm ON task_archives USING gin (task_name gin_trgm_ops);

-- DB-2: at most one link may extend a given prev_hash. With the advisory
-- xact lock in appendAuditChain this is defence-in-depth: a forked tail now
-- surfaces as a retryable 23505 instead of a permanently forked chain.
-- (No pre-clean: duplicate prev_hashes mean the chain already forked;
-- failing loudly is correct — there is no safe silent dedupe.)
CREATE UNIQUE INDEX IF NOT EXISTS uq_audit_chain_prev_hash ON audit_chain_log(prev_hash);

-- DB-5: findings integrity. Pre-clean first, then CHECKs + duplicate_of FK.
UPDATE findings SET status='pending'
WHERE status NOT IN ('pending','in_progress','confirmed','resolved','fixed','false_positive','ignored','duplicate','risk_accepted','needs_evidence','needs_review','quarantined','primitive');
UPDATE findings SET severity=''
WHERE severity NOT IN ('','critical','high','medium','low','informational','info');
UPDATE findings SET verification_status='unverified' WHERE verification_status='';
UPDATE findings SET verification_status='unverified'
WHERE verification_status NOT IN ('unverified','verified','blocked','not_assessed','false_positive');
UPDATE findings SET poe_level=0 WHERE poe_level < 0;
UPDATE findings SET poe_level=4 WHERE poe_level > 4;
UPDATE findings SET duplicate_of=NULL WHERE duplicate_of = id;
UPDATE findings SET duplicate_of=NULL
WHERE duplicate_of IS NOT NULL AND NOT EXISTS (SELECT 1 FROM findings p WHERE p.id = findings.duplicate_of);
ALTER TABLE findings DROP CONSTRAINT IF EXISTS ck_findings_status;
ALTER TABLE findings ADD CONSTRAINT ck_findings_status
    CHECK (status IN ('pending','in_progress','confirmed','resolved','fixed','false_positive','ignored','duplicate','risk_accepted','needs_evidence','needs_review','quarantined','primitive'));
ALTER TABLE findings DROP CONSTRAINT IF EXISTS ck_findings_severity;
ALTER TABLE findings ADD CONSTRAINT ck_findings_severity
    CHECK (severity IN ('','critical','high','medium','low','informational','info'));
ALTER TABLE findings DROP CONSTRAINT IF EXISTS ck_findings_verification;
ALTER TABLE findings ADD CONSTRAINT ck_findings_verification
    CHECK (verification_status IN ('','unverified','verified','blocked','not_assessed','false_positive'));
ALTER TABLE findings DROP CONSTRAINT IF EXISTS ck_findings_poe;
ALTER TABLE findings ADD CONSTRAINT ck_findings_poe CHECK (poe_level BETWEEN 0 AND 4);
ALTER TABLE findings DROP CONSTRAINT IF EXISTS ck_findings_duplicate_not_self;
ALTER TABLE findings ADD CONSTRAINT ck_findings_duplicate_not_self
    CHECK (duplicate_of IS NULL OR duplicate_of <> id);
ALTER TABLE findings DROP CONSTRAINT IF EXISTS fk_findings_duplicate_of;
ALTER TABLE findings ADD CONSTRAINT fk_findings_duplicate_of
    FOREIGN KEY (duplicate_of) REFERENCES findings(id) ON DELETE SET NULL;

-- DB-19: exclusions are unique per (task, lower(domain)); dedupe keeping the
-- earliest row before creating the index.
DELETE FROM task_scope_exclusion a
USING task_scope_exclusion b
WHERE a.task_id = b.task_id AND lower(a.domain) = lower(b.domain) AND a.id > b.id;
CREATE UNIQUE INDEX IF NOT EXISTS uq_task_scope_exclusion_task_domain
    ON task_scope_exclusion(task_id, lower(domain));

-- DB-19: task_scope payload CHECK mirroring company_scope (exactly the kind's
-- payload channel populated, others NULL). Pre-clean deletes malformed rows
-- (they authorize nothing sane — every reader keys payload off kind).
DELETE FROM task_scope ts WHERE NOT (
    (ts.kind = 'company' AND ts.company_id IS NOT NULL AND ts.domain IS NULL AND ts.net IS NULL AND ts.value IS NULL)
    OR (ts.kind IN ('root_domain','subdomain','dependency') AND ts.domain IS NOT NULL AND ts.company_id IS NULL AND ts.net IS NULL AND ts.value IS NULL)
    OR (ts.kind IN ('ip','cidr') AND ts.net IS NOT NULL AND ts.company_id IS NULL AND ts.domain IS NULL AND ts.value IS NULL)
    OR (ts.kind IN ('icp','keyword') AND ts.value IS NOT NULL AND ts.company_id IS NULL AND ts.domain IS NULL AND ts.net IS NULL)
);
ALTER TABLE task_scope DROP CONSTRAINT IF EXISTS ck_task_scope_payload;
ALTER TABLE task_scope ADD CONSTRAINT ck_task_scope_payload CHECK (
    (kind = 'company' AND company_id IS NOT NULL AND domain IS NULL AND net IS NULL AND value IS NULL)
    OR (kind IN ('root_domain','subdomain','dependency') AND domain IS NOT NULL AND company_id IS NULL AND net IS NULL AND value IS NULL)
    OR (kind IN ('ip','cidr') AND net IS NOT NULL AND company_id IS NULL AND domain IS NULL AND value IS NULL)
    OR (kind IN ('icp','keyword') AND value IS NOT NULL AND company_id IS NULL AND domain IS NULL AND net IS NULL)
);

-- DB-19: coverage history outcome CHECK, mirroring coverage_ledger. Invalid
-- historical outcomes are normalized to needs_follow_up (visible, not lost).
UPDATE coverage_ledger_history SET outcome='needs_follow_up'
WHERE outcome NOT IN ('reported','no_issue_found','ruled_out','not_applicable','needs_follow_up');
ALTER TABLE coverage_ledger_history DROP CONSTRAINT IF EXISTS ck_coverage_ledger_history_outcome;
ALTER TABLE coverage_ledger_history ADD CONSTRAINT ck_coverage_ledger_history_outcome
    CHECK (outcome IN ('reported','no_issue_found','ruled_out','not_applicable','needs_follow_up'));

-- DB-19: goal_proofs referential integrity. Orphan proofs (node/exploration
-- already gone) are deleted first — a proof whose evidence node no longer
-- exists proves nothing. ON DELETE CASCADE: intent cancellation deleting a
-- proof's nodes removes the now-meaningless proof with them.
DELETE FROM goal_proofs gp WHERE NOT EXISTS (SELECT 1 FROM explorations e WHERE e.id = gp.exploration_id);
DELETE FROM goal_proofs gp WHERE NOT EXISTS (SELECT 1 FROM exploration_nodes n WHERE n.id = gp.goal_node_id);
DELETE FROM goal_proofs gp WHERE NOT EXISTS (SELECT 1 FROM exploration_nodes n WHERE n.id = gp.evidence_node_id);
ALTER TABLE goal_proofs DROP CONSTRAINT IF EXISTS fk_goal_proofs_exploration;
ALTER TABLE goal_proofs ADD CONSTRAINT fk_goal_proofs_exploration
    FOREIGN KEY (exploration_id) REFERENCES explorations(id) ON DELETE CASCADE;
ALTER TABLE goal_proofs DROP CONSTRAINT IF EXISTS fk_goal_proofs_goal_node;
ALTER TABLE goal_proofs ADD CONSTRAINT fk_goal_proofs_goal_node
    FOREIGN KEY (goal_node_id) REFERENCES exploration_nodes(id) ON DELETE CASCADE;
ALTER TABLE goal_proofs DROP CONSTRAINT IF EXISTS fk_goal_proofs_evidence_node;
ALTER TABLE goal_proofs ADD CONSTRAINT fk_goal_proofs_evidence_node
    FOREIGN KEY (evidence_node_id) REFERENCES exploration_nodes(id) ON DELETE CASCADE;

-- DB-19: oob_hits.task_id was a bare BIGINT duplicating the token's task.
DELETE FROM oob_hits h WHERE NOT EXISTS (SELECT 1 FROM tasks t WHERE t.id = h.task_id);
ALTER TABLE oob_hits DROP CONSTRAINT IF EXISTS fk_oob_hits_task;
ALTER TABLE oob_hits ADD CONSTRAINT fk_oob_hits_task
    FOREIGN KEY (task_id) REFERENCES tasks(id) ON DELETE CASCADE;

-- DB-19: cold-review duplicate_of FK + verdict CHECK. No writer exists yet
-- (v46 table), so the verdict check enforces non-empty today; the writing
-- lane must adopt a fixed verdict vocabulary and tighten this CHECK then.
DELETE FROM finding_cold_reviews WHERE btrim(verdict) = '';
UPDATE finding_cold_reviews SET duplicate_of=NULL WHERE duplicate_of = finding_id;
UPDATE finding_cold_reviews cr SET duplicate_of=NULL
WHERE cr.duplicate_of IS NOT NULL AND NOT EXISTS (SELECT 1 FROM findings f WHERE f.id = cr.duplicate_of);
ALTER TABLE finding_cold_reviews DROP CONSTRAINT IF EXISTS ck_cold_reviews_verdict;
ALTER TABLE finding_cold_reviews ADD CONSTRAINT ck_cold_reviews_verdict
    CHECK (char_length(btrim(verdict)) > 0);
ALTER TABLE finding_cold_reviews DROP CONSTRAINT IF EXISTS ck_cold_reviews_duplicate_not_self;
ALTER TABLE finding_cold_reviews ADD CONSTRAINT ck_cold_reviews_duplicate_not_self
    CHECK (duplicate_of IS NULL OR duplicate_of <> finding_id);
ALTER TABLE finding_cold_reviews DROP CONSTRAINT IF EXISTS fk_cold_reviews_duplicate_of;
ALTER TABLE finding_cold_reviews ADD CONSTRAINT fk_cold_reviews_duplicate_of
    FOREIGN KEY (duplicate_of) REFERENCES findings(id) ON DELETE SET NULL;

-- DB-21: an escalation can never be its own parent.
UPDATE finding_escalations SET parent_finding=NULL WHERE parent_finding = finding_id;
ALTER TABLE finding_escalations DROP CONSTRAINT IF EXISTS ck_finding_escalations_parent_not_self;
ALTER TABLE finding_escalations ADD CONSTRAINT ck_finding_escalations_parent_not_self
    CHECK (parent_finding IS NULL OR parent_finding <> finding_id);

-- DB-20: the assets.task_ids sync trigger must only delete provenance rows IT
-- owns (source='system'). It previously deleted every link not in the new
-- task_ids array, wiping manual/agent/legacy provenance on any task_ids
-- rewrite. Manual provenance now survives array rewrites.
CREATE OR REPLACE FUNCTION sync_task_asset_links() RETURNS trigger AS $$
BEGIN
    INSERT INTO task_asset_links(task_id, asset_id, source, source_summary)
    SELECT task.id, NEW.id, 'system', 'linked automatically while the task was running'
    FROM unnest(NEW.task_ids) AS requested(task_id)
    JOIN tasks task ON task.id=requested.task_id AND task.deleted_at IS NULL
    ON CONFLICT (task_id, asset_id) DO NOTHING;

    DELETE FROM task_asset_links link
    WHERE link.asset_id=NEW.id
      AND link.source='system'
      AND NOT (link.task_id=ANY(NEW.task_ids));
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- DB-20: soft-deleting a task clears its asset links (all provenance): rows
-- pointing at a deleted task are noise for every reader, and the FK cascade
-- only fires on hard DELETE. System links re-derive from assets.task_ids on
-- the next asset write if the task is ever un-deleted; manual provenance is
-- re-declared by the caller.
CREATE OR REPLACE FUNCTION clear_task_asset_links_on_soft_delete() RETURNS trigger AS $$
BEGIN
    IF OLD.deleted_at IS NULL AND NEW.deleted_at IS NOT NULL THEN
        DELETE FROM task_asset_links WHERE task_id = NEW.id;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS trg_tasks_softdelete_clear_links ON tasks;
CREATE TRIGGER trg_tasks_softdelete_clear_links
    AFTER UPDATE OF deleted_at ON tasks
    FOR EACH ROW EXECUTE FUNCTION clear_task_asset_links_on_soft_delete();

-- v56 (P2-20, ported from ARTEX migrations 0015/0016/0018/0019/0020): inbound
-- chat bridges. One row per transport kind ('telegram' first). config is
-- sealed at rest by db/secrets.go (sealJSON, like notification channels; it
-- holds the bot token) and masked in API responses. allowed_chats is the
-- allowlist of chat ids, a JSON array of strings. Only listed chats are
-- served; an empty list serves none and only tells each chat its ID.
-- allowed_users lists the user ids that may use the bot inside an allowed
-- group chat. poll_offset is the transport's update cursor, committed before
-- an update is acted on so a restart never replays a command. config_version
-- grows on every save; the poller writes its cursor only for the version it
-- read. share_text gates free-form excerpts (main-agent answers, unnamed-task
-- descriptions); off keeps every message to fixed wording, titles, statuses,
-- counts and links.
CREATE TABLE IF NOT EXISTS chat_bridges (
    id             BIGSERIAL PRIMARY KEY,
    kind           TEXT NOT NULL UNIQUE,
    enabled        BOOLEAN NOT NULL DEFAULT false,
    config         JSONB NOT NULL DEFAULT '{}'::jsonb,
    allowed_chats  JSONB NOT NULL DEFAULT '[]'::jsonb,
    allowed_users  JSONB NOT NULL DEFAULT '[]'::jsonb,
    share_text     BOOLEAN NOT NULL DEFAULT false,
    poll_offset    BIGINT NOT NULL DEFAULT 0,
    config_version BIGINT NOT NULL DEFAULT 1,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- The task each chat selected with /task, so the selection survives a
-- restart. chat_type decides whether a chat can act on an approval push: a
-- group needs at least one allowed user to press the buttons. Rows written
-- before the type was recorded keep '' and count as groups.
CREATE TABLE IF NOT EXISTS chat_bridge_chats (
    kind       TEXT NOT NULL REFERENCES chat_bridges(kind) ON DELETE CASCADE,
    chat_id    TEXT NOT NULL,
    task_id    BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    chat_type  TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (kind, chat_id)
);
CREATE INDEX IF NOT EXISTS chat_bridge_chats_task_idx ON chat_bridge_chats(task_id);

-- One row per (chat, pending request). nonce_hash is the SHA-256 of the
-- one-time nonce carried in the buttons' callback data. The nonce itself is
-- never stored, so reading this table does not give a usable button press. A
-- press counts once, only from the chat and message it was sent to, and only
-- before expires_at. closed_at records when the buttons stopped working, and
-- closed_by why: the user who pressed, "decided" when Obsidra decided first,
-- "expired", or "send-failed".
CREATE TABLE IF NOT EXISTS chat_bridge_approvals (
    id           BIGSERIAL PRIMARY KEY,
    kind         TEXT NOT NULL REFERENCES chat_bridges(kind) ON DELETE CASCADE,
    chat_id      TEXT NOT NULL,
    pending_id   BIGINT NOT NULL REFERENCES intercept_pending(id) ON DELETE CASCADE,
    nonce_hash   TEXT NOT NULL UNIQUE,
    message_id   TEXT NOT NULL DEFAULT '',
    message_text TEXT NOT NULL DEFAULT '',
    expires_at   TIMESTAMPTZ NOT NULL,
    closed_at    TIMESTAMPTZ,
    closed_by    TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (kind, chat_id, pending_id)
);
CREATE INDEX IF NOT EXISTS chat_bridge_approvals_open_idx ON chat_bridge_approvals(kind) WHERE closed_at IS NULL;

-- =====================================================================
-- S59. Evidence-gated working-control memory + deterministic hint TTL (v59)
-- =====================================================================
-- A working control is a proven target recipe (e.g. POST ... action=mark_review
-- with required field payout -> receipt) captured from recorded evidence and a
-- distinct negative control. Rows are cross-run: run_task_id points at the run
-- that proved it, evidence_ref/control_ref resolve to recorded rows, and the
-- recipe's contradiction triggers or the last-confirmed TTL expire it. No raw
-- secrets/flags or free-form opinions are stored.
CREATE TABLE IF NOT EXISTS working_controls (
    id               BIGSERIAL PRIMARY KEY,
    host             TEXT NOT NULL,
    name             TEXT NOT NULL,
    line             TEXT NOT NULL,
    recipe           JSONB NOT NULL DEFAULT '{}'::jsonb,
    run_task_id      BIGINT NOT NULL,
    finding_id       BIGINT,
    evidence_ref     TEXT NOT NULL,
    control_ref      TEXT NOT NULL,
    confirmations    INTEGER NOT NULL DEFAULT 1,
    last_confirmed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at       TIMESTAMPTZ NOT NULL,
    status           TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','expired')),
    expired_reason   TEXT NOT NULL DEFAULT '',
    expired_by_ref   TEXT NOT NULL DEFAULT '',
    created_by       TEXT NOT NULL DEFAULT '',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    expired_at       TIMESTAMPTZ,
    UNIQUE (host, name)
);
CREATE INDEX IF NOT EXISTS idx_working_controls_host
    ON working_controls(host, status, expires_at DESC, id DESC);

-- Hints are transient strategic notes, not records: every hint gets a
-- deterministic expiry. AddNode sets it for new hints; the migration backfills
-- existing active hints so stale ones die on the first GC pass. The background
-- GC marks expired hints consumed (state check already allows consumed).
ALTER TABLE exploration_nodes ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;
UPDATE exploration_nodes SET expires_at = COALESCE(updated_at, created_at) + interval '30 minutes'
WHERE kind = 'hint' AND state = 'active' AND expires_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_exploration_hints_expiry
    ON exploration_nodes(exploration_id, kind, state, expires_at) WHERE kind = 'hint';

-- Evidence reconciliation provenance (Biaz pending-evidence restore): the report
-- may persist the hint node cited at filing time so a later read-only projection
-- can recover refs the reporter forgot to copy, without mining prose or unlinked
-- records. Nullable: pre-existing findings stay unlinked and restore nothing.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS evidence_hint_node_id BIGINT;

-- Per-task sealed guard policy history (Biaz guard sealing): every revision is
-- write-once; the guard validates the snapshot digest before evaluating a call,
-- and the same revision/digest is rendered into agent instructions and recorded
-- on audit/approval decisions. Global rule edits bump guard_policy_revision and
-- the next ensure seals a new revision for the task.
CREATE TABLE IF NOT EXISTS task_guard_policy (
    task_id         BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    revision        BIGINT NOT NULL,
    global_revision BIGINT NOT NULL DEFAULT 0,
    digest          TEXT NOT NULL,
    snapshot        JSONB NOT NULL,
    source          TEXT NOT NULL DEFAULT 'system_default',
    sealed_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (task_id, revision)
);
CREATE INDEX IF NOT EXISTS idx_task_guard_policy_latest
    ON task_guard_policy(task_id, revision DESC);

-- RSI evolution registry (Slice 1, shadow-only): strategy candidates are
-- versioned proposals with a governed lifecycle. Nothing reads this table to
-- change prompts, skills, or settings; promotion/rollback are recorded by an
-- operator/agent explicitly and are not consumed automatically.
CREATE TABLE IF NOT EXISTS rsi_strategy_candidates (
    id              BIGSERIAL PRIMARY KEY,
    title           TEXT NOT NULL,
    target          TEXT NOT NULL,  -- planner-prompt | worker-prompt | skill:<name> | tool-guidance:<name>
    hypothesis      TEXT NOT NULL,  -- capability-gap explanation this candidate addresses
    patch           JSONB NOT NULL DEFAULT '{}'::jsonb,  -- described change; stored, never applied
    status          TEXT NOT NULL DEFAULT 'proposed'
                    CHECK (status IN ('proposed','benchmarked','shadow','promoted','rejected','rolled_back')),
    benchmark_refs  JSONB NOT NULL DEFAULT '[]'::jsonb,
    benchmark_notes TEXT NOT NULL DEFAULT '',
    created_by      TEXT NOT NULL DEFAULT '',
    decided_by      TEXT NOT NULL DEFAULT '',
    decision_note   TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_rsi_candidates_pending_title
    ON rsi_strategy_candidates(title) WHERE status = 'proposed';
CREATE INDEX IF NOT EXISTS idx_rsi_candidates_status
    ON rsi_strategy_candidates(status, created_at DESC);
DROP TRIGGER IF EXISTS trg_rsi_strategy_candidates_upd ON rsi_strategy_candidates;
CREATE TRIGGER trg_rsi_strategy_candidates_upd BEFORE UPDATE ON rsi_strategy_candidates
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- Capability snapshots: point-in-time aggregates over existing research tables
-- (tasks/findings/hypotheses/lessons/skill_usage/llm_usage). Metrics are JSON so
-- the snapshot schema does not have to change for each new metric; keys are
-- defined by CapabilityMetrics in db/rsi_evolution.go.
CREATE TABLE IF NOT EXISTS rsi_capability_snapshots (
    id           BIGSERIAL PRIMARY KEY,
    window_start TIMESTAMPTZ NOT NULL,
    window_end   TIMESTAMPTZ NOT NULL,
    generated_by TEXT NOT NULL DEFAULT '',
    metrics      JSONB NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (window_end > window_start)
);
CREATE INDEX IF NOT EXISTS idx_rsi_capability_snapshots_created
    ON rsi_capability_snapshots(created_at DESC);

-- =====================================================================
-- RSI shared operator audit (foundation, schema v62)
-- Append-only trail for every operator control action in the RSI evolution
-- plane. Written in the same transaction as the action it records; callers
-- pass allowlisted structural summaries only (no secrets/raw target data).
-- =====================================================================
CREATE TABLE IF NOT EXISTS rsi_audit_log (
    id          BIGSERIAL PRIMARY KEY,
    actor       TEXT NOT NULL CHECK (actor <> ''),
    action      TEXT NOT NULL CHECK (action <> ''),
    object_kind TEXT NOT NULL CHECK (object_kind <> ''),
    object_id   TEXT NOT NULL DEFAULT '',
    reason      TEXT NOT NULL DEFAULT '',
    before      JSONB NOT NULL DEFAULT '{}'::jsonb,
    after       JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_rsi_audit_log_created ON rsi_audit_log(created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_rsi_audit_log_object ON rsi_audit_log(object_kind, object_id);
CREATE INDEX IF NOT EXISTS idx_rsi_audit_log_actor ON rsi_audit_log(actor, created_at DESC);
CREATE OR REPLACE FUNCTION rsi_audit_log_immutable() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'rsi_audit_log is append-only: % is not permitted', TG_OP;
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS trg_rsi_audit_log_immutable ON rsi_audit_log;
CREATE TRIGGER trg_rsi_audit_log_immutable
    BEFORE UPDATE OR DELETE ON rsi_audit_log
    FOR EACH ROW EXECUTE FUNCTION rsi_audit_log_immutable();
DROP TRIGGER IF EXISTS trg_rsi_audit_log_immutable_truncate ON rsi_audit_log;
CREATE TRIGGER trg_rsi_audit_log_immutable_truncate
    BEFORE TRUNCATE ON rsi_audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION rsi_audit_log_immutable();

-- =====================================================================
-- RSI benchmark evidence registry (schema v63)
-- Immutable benchmark-run records used to verify candidate promotion
-- evidence, plus append-only resolved-evidence snapshots frozen at each
-- shadow/promotion transition. Referenced runs cannot be withdrawn or deleted.
-- =====================================================================
CREATE TABLE IF NOT EXISTS rsi_benchmark_runs (
    id              BIGSERIAL PRIMARY KEY,
    run_key         TEXT NOT NULL UNIQUE
                    CHECK (run_key ~ '^[A-Za-z0-9][A-Za-z0-9._:-]*$' AND char_length(run_key) BETWEEN 3 AND 160),
    target          TEXT NOT NULL CHECK (target <> ''),
    subject_kind    TEXT NOT NULL DEFAULT 'candidate'
                    CHECK (subject_kind IN ('candidate','baseline','other')),
    candidate_id    BIGINT REFERENCES rsi_strategy_candidates(id) ON DELETE RESTRICT,
    subject_version TEXT NOT NULL CHECK (subject_version <> ''),
    subject_sha256  TEXT NOT NULL CHECK (subject_sha256 ~ '^[0-9a-f]{64}$'),
    evaluator       TEXT NOT NULL CHECK (evaluator <> ''),
    suite_key       TEXT NOT NULL CHECK (suite_key <> ''),
    suite_version   TEXT NOT NULL CHECK (suite_version <> ''),
    fixture_version TEXT NOT NULL CHECK (fixture_version <> ''),
    baseline_version TEXT NOT NULL DEFAULT '',
    metrics         JSONB NOT NULL DEFAULT '{}'::jsonb,
    result_summary  TEXT NOT NULL DEFAULT '',
    verdict         TEXT NOT NULL DEFAULT ''
                    CHECK (verdict IN ('','improved','regressed','inconclusive','equivalent','blocked')),
    status          TEXT NOT NULL DEFAULT 'completed'
                    CHECK (status IN ('completed','failed','incomplete')),
    artifact_ref    TEXT NOT NULL DEFAULT '',
    artifact_sha256 TEXT NOT NULL CHECK (artifact_sha256 ~ '^[0-9a-f]{64}$'),
    started_at      TIMESTAMPTZ,
    completed_at    TIMESTAMPTZ,
    created_by      TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    withdrawn_at    TIMESTAMPTZ,
    withdrawn_by    TEXT NOT NULL DEFAULT '',
    withdraw_reason TEXT NOT NULL DEFAULT '',
    CHECK ((subject_kind = 'candidate') = (candidate_id IS NOT NULL)),
    CHECK (status <> 'completed' OR verdict <> ''),
    CHECK (withdrawn_at IS NULL OR (withdrawn_by <> '' AND withdraw_reason <> ''))
);
CREATE INDEX IF NOT EXISTS idx_rsi_benchmark_runs_candidate ON rsi_benchmark_runs(candidate_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_rsi_benchmark_runs_suite ON rsi_benchmark_runs(suite_key, suite_version);
CREATE INDEX IF NOT EXISTS idx_rsi_benchmark_runs_target ON rsi_benchmark_runs(target, created_at DESC);

CREATE TABLE IF NOT EXISTS rsi_candidate_evidence_snapshots (
    id            BIGSERIAL PRIMARY KEY,
    candidate_id  BIGINT NOT NULL REFERENCES rsi_strategy_candidates(id) ON DELETE RESTRICT,
    transition    TEXT NOT NULL CHECK (transition IN ('shadow','promoted')),
    resolved_refs JSONB NOT NULL,
    refs_digest   TEXT NOT NULL CHECK (refs_digest ~ '^[0-9a-f]{64}$'),
    verified_by   TEXT NOT NULL DEFAULT '',
    verified_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_rsi_candidate_evidence_snapshots_candidate
    ON rsi_candidate_evidence_snapshots(candidate_id, id DESC);

-- Benchmark runs are immutable once recorded. The only permitted UPDATE is a
-- single withdrawal transition (withdrawn_at/withdrawn_by/withdraw_reason) on a
-- run not referenced by shadow/promoted/rolled-back candidates or frozen
-- evidence snapshots. DELETE is always rejected.
CREATE OR REPLACE FUNCTION rsi_benchmark_run_immutable() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'rsi_benchmark_runs is append-only: DELETE is not permitted for run %', OLD.run_key;
    END IF;
    IF OLD.withdrawn_at IS NOT NULL THEN
        RAISE EXCEPTION 'benchmark run % is withdrawn and immutable', OLD.run_key;
    END IF;
    IF NEW.withdrawn_at IS NULL OR NEW.withdrawn_by = '' OR NEW.withdraw_reason = '' THEN
        RAISE EXCEPTION 'rsi_benchmark_runs content is immutable: run %', OLD.run_key;
    END IF;
    IF NEW.id IS DISTINCT FROM OLD.id
        OR NEW.run_key IS DISTINCT FROM OLD.run_key
        OR NEW.target IS DISTINCT FROM OLD.target
        OR NEW.subject_kind IS DISTINCT FROM OLD.subject_kind
        OR NEW.candidate_id IS DISTINCT FROM OLD.candidate_id
        OR NEW.subject_version IS DISTINCT FROM OLD.subject_version
        OR NEW.subject_sha256 IS DISTINCT FROM OLD.subject_sha256
        OR NEW.evaluator IS DISTINCT FROM OLD.evaluator
        OR NEW.suite_key IS DISTINCT FROM OLD.suite_key
        OR NEW.suite_version IS DISTINCT FROM OLD.suite_version
        OR NEW.fixture_version IS DISTINCT FROM OLD.fixture_version
        OR NEW.baseline_version IS DISTINCT FROM OLD.baseline_version
        OR NEW.metrics IS DISTINCT FROM OLD.metrics
        OR NEW.result_summary IS DISTINCT FROM OLD.result_summary
        OR NEW.verdict IS DISTINCT FROM OLD.verdict
        OR NEW.status IS DISTINCT FROM OLD.status
        OR NEW.artifact_ref IS DISTINCT FROM OLD.artifact_ref
        OR NEW.artifact_sha256 IS DISTINCT FROM OLD.artifact_sha256
        OR NEW.started_at IS DISTINCT FROM OLD.started_at
        OR NEW.completed_at IS DISTINCT FROM OLD.completed_at
        OR NEW.created_by IS DISTINCT FROM OLD.created_by
        OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'rsi_benchmark_runs content is immutable: run %', OLD.run_key;
    END IF;
    IF EXISTS (
        SELECT 1 FROM rsi_strategy_candidates c
        WHERE c.status IN ('shadow','promoted','rolled_back')
          AND EXISTS (
              SELECT 1 FROM jsonb_array_elements(
                  CASE WHEN jsonb_typeof(c.benchmark_refs) = 'array' THEN c.benchmark_refs ELSE '[]'::jsonb END
              ) el
              WHERE (jsonb_typeof(el) = 'string' AND (el #>> '{}') = OLD.run_key)
                 OR (jsonb_typeof(el) = 'object' AND (el->>'run_key') = OLD.run_key)
          )
    ) OR EXISTS (
        SELECT 1 FROM rsi_candidate_evidence_snapshots s, jsonb_array_elements(s.resolved_refs) el
        WHERE (el->>'run_key') = OLD.run_key
    ) THEN
        RAISE EXCEPTION 'benchmark run % is referenced by shadow/promoted/rolled-back evidence and cannot be withdrawn', OLD.run_key;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS trg_rsi_benchmark_runs_immutable ON rsi_benchmark_runs;
CREATE TRIGGER trg_rsi_benchmark_runs_immutable
    BEFORE UPDATE OR DELETE ON rsi_benchmark_runs
    FOR EACH ROW EXECUTE FUNCTION rsi_benchmark_run_immutable();
CREATE OR REPLACE FUNCTION rsi_benchmark_run_no_truncate() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'rsi_benchmark_runs is append-only: TRUNCATE is not permitted';
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS trg_rsi_benchmark_run_no_truncate ON rsi_benchmark_runs;
CREATE TRIGGER trg_rsi_benchmark_run_no_truncate
    BEFORE TRUNCATE ON rsi_benchmark_runs
    FOR EACH STATEMENT EXECUTE FUNCTION rsi_benchmark_run_no_truncate();

CREATE OR REPLACE FUNCTION rsi_candidate_evidence_snapshot_immutable() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'rsi_candidate_evidence_snapshots is append-only: % is not permitted', TG_OP;
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS trg_rsi_candidate_evidence_snapshot_immutable ON rsi_candidate_evidence_snapshots;
CREATE TRIGGER trg_rsi_candidate_evidence_snapshot_immutable
    BEFORE UPDATE OR DELETE ON rsi_candidate_evidence_snapshots
    FOR EACH ROW EXECUTE FUNCTION rsi_candidate_evidence_snapshot_immutable();
DROP TRIGGER IF EXISTS trg_rsi_candidate_evidence_snapshot_immutable_truncate ON rsi_candidate_evidence_snapshots;
CREATE TRIGGER trg_rsi_candidate_evidence_snapshot_immutable_truncate
    BEFORE TRUNCATE ON rsi_candidate_evidence_snapshots
    FOR EACH STATEMENT EXECUTE FUNCTION rsi_candidate_evidence_snapshot_immutable();

-- =====================================================================
-- RSI shadow evaluation, versioned strategy artifacts, activation and
-- rollback (schema v64). Each strategy version is an immutable artifact
-- snapshot; rsi_strategy_targets points at the active/previous known-good
-- version (NULL = built-in behavior). Rollbacks are audited and can fail
-- safely without changing the active pointer.
-- =====================================================================
CREATE TABLE IF NOT EXISTS rsi_shadow_evaluations (
    id               BIGSERIAL PRIMARY KEY,
    candidate_id     BIGINT NOT NULL REFERENCES rsi_strategy_candidates(id) ON DELETE RESTRICT,
    target           TEXT NOT NULL CHECK (target <> ''),
    baseline_version TEXT NOT NULL DEFAULT '',
    baseline_sha256  TEXT NOT NULL DEFAULT '' CHECK (baseline_sha256 = '' OR baseline_sha256 ~ '^[0-9a-f]{64}$'),
    candidate_version TEXT NOT NULL DEFAULT '',
    candidate_sha256 TEXT NOT NULL DEFAULT '' CHECK (candidate_sha256 = '' OR candidate_sha256 ~ '^[0-9a-f]{64}$'),
    suite_key        TEXT NOT NULL CHECK (suite_key <> ''),
    suite_version    TEXT NOT NULL CHECK (suite_version <> ''),
    fixture_version  TEXT NOT NULL CHECK (fixture_version <> ''),
    evaluator        TEXT NOT NULL CHECK (evaluator <> ''),
    status           TEXT NOT NULL DEFAULT 'pending'
                     CHECK (status IN ('pending','running','completed','failed','incomplete')),
    verdict          TEXT NOT NULL DEFAULT ''
                     CHECK (verdict IN ('','improved','regressed','inconclusive','equivalent','blocked')),
    metrics          JSONB NOT NULL DEFAULT '{}'::jsonb,
    reproducibility  JSONB NOT NULL DEFAULT '{}'::jsonb,
    error            TEXT NOT NULL DEFAULT '',
    created_by       TEXT NOT NULL DEFAULT '',
    started_at       TIMESTAMPTZ,
    completed_at     TIMESTAMPTZ,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (status <> 'completed' OR verdict <> '')
);
CREATE INDEX IF NOT EXISTS idx_rsi_shadow_evaluations_candidate ON rsi_shadow_evaluations(candidate_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_rsi_shadow_evaluations_status ON rsi_shadow_evaluations(status, id DESC);

CREATE TABLE IF NOT EXISTS rsi_strategy_versions (
    id              BIGSERIAL PRIMARY KEY,
    target          TEXT NOT NULL CHECK (target <> ''),
    version_label   TEXT NOT NULL CHECK (version_label <> ''),
    artifact        JSONB NOT NULL,
    artifact_sha256 TEXT NOT NULL CHECK (artifact_sha256 ~ '^[0-9a-f]{64}$'),
    candidate_id    BIGINT REFERENCES rsi_strategy_candidates(id) ON DELETE RESTRICT,
    evaluation_id   BIGINT REFERENCES rsi_shadow_evaluations(id) ON DELETE RESTRICT,
    created_by      TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (target, version_label)
);
CREATE INDEX IF NOT EXISTS idx_rsi_strategy_versions_target ON rsi_strategy_versions(target, id DESC);

CREATE TABLE IF NOT EXISTS rsi_strategy_targets (
    target             TEXT PRIMARY KEY,
    active_version_id  BIGINT REFERENCES rsi_strategy_versions(id) ON DELETE RESTRICT,
    previous_version_id BIGINT REFERENCES rsi_strategy_versions(id) ON DELETE RESTRICT,
    rollback_policy    JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_by         TEXT NOT NULL DEFAULT '',
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS rsi_strategy_rollbacks (
    id              BIGSERIAL PRIMARY KEY,
    target          TEXT NOT NULL CHECK (target <> ''),
    from_version_id BIGINT REFERENCES rsi_strategy_versions(id) ON DELETE RESTRICT,
    to_version_id   BIGINT REFERENCES rsi_strategy_versions(id) ON DELETE RESTRICT,
    trigger         TEXT NOT NULL CHECK (trigger IN ('operator','automatic')),
    reason          TEXT NOT NULL CHECK (reason <> ''),
    evidence        JSONB NOT NULL DEFAULT '{}'::jsonb,
    actor           TEXT NOT NULL DEFAULT '',
    outcome         TEXT NOT NULL DEFAULT 'pending' CHECK (outcome IN ('pending','succeeded','failed')),
    error           TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at    TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_rsi_strategy_rollbacks_target ON rsi_strategy_rollbacks(target, created_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS rsi_strategy_activations (
    id                 BIGSERIAL PRIMARY KEY,
    target             TEXT NOT NULL CHECK (target <> ''),
    action             TEXT NOT NULL CHECK (action IN ('promote','rollback')),
    version_id         BIGINT REFERENCES rsi_strategy_versions(id) ON DELETE RESTRICT,
    previous_version_id BIGINT REFERENCES rsi_strategy_versions(id) ON DELETE RESTRICT,
    candidate_id       BIGINT REFERENCES rsi_strategy_candidates(id) ON DELETE RESTRICT,
    evaluation_id      BIGINT REFERENCES rsi_shadow_evaluations(id) ON DELETE RESTRICT,
    rollback_id        BIGINT REFERENCES rsi_strategy_rollbacks(id) ON DELETE RESTRICT,
    actor              TEXT NOT NULL CHECK (actor <> ''),
    reason             TEXT NOT NULL DEFAULT '',
    evidence           JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_rsi_strategy_activations_target ON rsi_strategy_activations(target, id DESC);

CREATE OR REPLACE FUNCTION rsi_shadow_evaluation_immutable() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'rsi_shadow_evaluations is append-only: DELETE is not permitted';
    END IF;
    IF OLD.status IN ('completed','failed','incomplete') THEN
        RAISE EXCEPTION 'rsi_shadow_evaluations row % is terminal and immutable', OLD.id;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS trg_rsi_shadow_evaluation_immutable ON rsi_shadow_evaluations;
CREATE TRIGGER trg_rsi_shadow_evaluation_immutable
    BEFORE UPDATE OR DELETE ON rsi_shadow_evaluations
    FOR EACH ROW EXECUTE FUNCTION rsi_shadow_evaluation_immutable();

CREATE OR REPLACE FUNCTION rsi_strategy_version_immutable() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'rsi_strategy_versions is append-only: % is not permitted', TG_OP;
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS trg_rsi_strategy_version_immutable ON rsi_strategy_versions;
CREATE TRIGGER trg_rsi_strategy_version_immutable
    BEFORE UPDATE OR DELETE ON rsi_strategy_versions
    FOR EACH ROW EXECUTE FUNCTION rsi_strategy_version_immutable();
DROP TRIGGER IF EXISTS trg_rsi_strategy_version_immutable_truncate ON rsi_strategy_versions;
CREATE TRIGGER trg_rsi_strategy_version_immutable_truncate
    BEFORE TRUNCATE ON rsi_strategy_versions
    FOR EACH STATEMENT EXECUTE FUNCTION rsi_strategy_version_immutable();

CREATE OR REPLACE FUNCTION rsi_strategy_activation_immutable() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'rsi_strategy_activations is append-only: % is not permitted', TG_OP;
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS trg_rsi_strategy_activation_immutable ON rsi_strategy_activations;
CREATE TRIGGER trg_rsi_strategy_activation_immutable
    BEFORE UPDATE OR DELETE ON rsi_strategy_activations
    FOR EACH ROW EXECUTE FUNCTION rsi_strategy_activation_immutable();

CREATE OR REPLACE FUNCTION rsi_strategy_rollback_immutable() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'rsi_strategy_rollbacks is append-only: DELETE is not permitted';
    END IF;
    IF NEW.id IS DISTINCT FROM OLD.id
        OR NEW.target IS DISTINCT FROM OLD.target
        OR NEW.from_version_id IS DISTINCT FROM OLD.from_version_id
        OR NEW.to_version_id IS DISTINCT FROM OLD.to_version_id
        OR NEW.trigger IS DISTINCT FROM OLD.trigger
        OR NEW.reason IS DISTINCT FROM OLD.reason
        OR NEW.evidence IS DISTINCT FROM OLD.evidence
        OR NEW.actor IS DISTINCT FROM OLD.actor
        OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'rsi_strategy_rollbacks content is immutable (only outcome/error/completed_at may change)';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS trg_rsi_strategy_rollback_immutable ON rsi_strategy_rollbacks;
CREATE TRIGGER trg_rsi_strategy_rollback_immutable
    BEFORE UPDATE OR DELETE ON rsi_strategy_rollbacks
    FOR EACH ROW EXECUTE FUNCTION rsi_strategy_rollback_immutable();

-- Statement-level TRUNCATE guards for append-only/terminal-immutable tables.
CREATE OR REPLACE FUNCTION rsi_append_only_no_truncate() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION '% is append-only: TRUNCATE is not permitted', TG_TABLE_NAME;
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS trg_rsi_shadow_evaluation_no_truncate ON rsi_shadow_evaluations;
CREATE TRIGGER trg_rsi_shadow_evaluation_no_truncate
    BEFORE TRUNCATE ON rsi_shadow_evaluations
    FOR EACH STATEMENT EXECUTE FUNCTION rsi_append_only_no_truncate();
DROP TRIGGER IF EXISTS trg_rsi_strategy_activation_no_truncate ON rsi_strategy_activations;
CREATE TRIGGER trg_rsi_strategy_activation_no_truncate
    BEFORE TRUNCATE ON rsi_strategy_activations
    FOR EACH STATEMENT EXECUTE FUNCTION rsi_append_only_no_truncate();
DROP TRIGGER IF EXISTS trg_rsi_strategy_rollback_no_truncate ON rsi_strategy_rollbacks;
CREATE TRIGGER trg_rsi_strategy_rollback_no_truncate
    BEFORE TRUNCATE ON rsi_strategy_rollbacks
    FOR EACH STATEMENT EXECUTE FUNCTION rsi_append_only_no_truncate();

-- =====================================================================
-- RSI memory lifecycle and Dreamer (schema v65). Graph fact supersession
-- relations, Dreamer memory proposals, blindspot queue, KB usage/retirement,
-- legislation dismiss/expiry/rollback, and scoped target learnings.
-- =====================================================================
-- 1) exploration_edges relation vocabulary: add supersedes / contradicts.
DO $$
DECLARE cname text;
BEGIN
    FOR cname IN
        SELECT conname FROM pg_constraint
        WHERE conrelid = 'exploration_edges'::regclass AND contype = 'c'
          AND pg_get_constraintdef(oid) LIKE '%rel%'
          AND pg_get_constraintdef(oid) NOT LIKE '%supersedes%'
    LOOP
        EXECUTE 'ALTER TABLE exploration_edges DROP CONSTRAINT ' || quote_ident(cname);
    END LOOP;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'exploration_edges'::regclass AND conname = 'ck_edge_rel'
    ) THEN
        ALTER TABLE exploration_edges ADD CONSTRAINT ck_edge_rel
            CHECK (rel IN ('spawns','derived_from','yields','proves','covers','supersedes','contradicts'));
    END IF;
END $$;
CREATE INDEX IF NOT EXISTS idx_expnodes_fact_claim
    ON exploration_nodes(exploration_id, (payload->>'claim_key')) WHERE kind='fact';

-- 2) Dreamer memory proposals (shadow stores pending; on auto-applies eligible
-- fact/relation proposals as inferred facts with lineage/supersession).
CREATE TABLE IF NOT EXISTS rsi_memory_proposals (
    id                   BIGSERIAL PRIMARY KEY,
    task_id              BIGINT REFERENCES tasks(id) ON DELETE SET NULL,
    exploration_id       BIGINT REFERENCES explorations(id) ON DELETE SET NULL,
    batch_id             BIGINT REFERENCES task_dreamer_batches(id) ON DELETE SET NULL,
    proposal_index       INTEGER NOT NULL DEFAULT 0,
    kind                 TEXT NOT NULL CHECK (kind IN ('fact','relation','blindspot','caution','other')),
    payload              JSONB NOT NULL,
    confidence           TEXT NOT NULL DEFAULT 'inferred',
    provenance           TEXT NOT NULL DEFAULT 'unverified',
    status               TEXT NOT NULL DEFAULT 'pending'
                         CHECK (status IN ('pending','applied','rejected','withdrawn')),
    auto_applied         BOOLEAN NOT NULL DEFAULT false,
    applied_fact_node_id BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    supersedes_fact_id   BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    reviewed_by          TEXT NOT NULL DEFAULT '',
    reviewed_at          TIMESTAMPTZ,
    review_reason        TEXT NOT NULL DEFAULT '',
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_rsi_memory_proposals_batch_idx
    ON rsi_memory_proposals(batch_id, proposal_index) WHERE batch_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_rsi_memory_proposals_task_status
    ON rsi_memory_proposals(task_id, status, id DESC);
CREATE INDEX IF NOT EXISTS idx_rsi_memory_proposals_batch
    ON rsi_memory_proposals(batch_id);

-- 3) Blindspot queue (dedupe-upserted; operator-visible; never silently dropped).
CREATE TABLE IF NOT EXISTS rsi_blindspots (
    id              BIGSERIAL PRIMARY KEY,
    dedupe_key      TEXT NOT NULL UNIQUE,
    task_id         BIGINT REFERENCES tasks(id) ON DELETE SET NULL,
    exploration_id  BIGINT REFERENCES explorations(id) ON DELETE SET NULL,
    company_id      BIGINT REFERENCES companies(id) ON DELETE SET NULL,
    source          TEXT NOT NULL CHECK (source IN ('dreamer','reviewer','planner','worker','conflict','edge','operator')),
    category        TEXT NOT NULL CHECK (category IN ('gap','unknown','contradiction','missing_evidence','other')),
    summary         TEXT NOT NULL,
    detail          TEXT NOT NULL DEFAULT '',
    evidence        JSONB NOT NULL DEFAULT '[]'::jsonb,
    status          TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','reviewed','resolved','dismissed')),
    occurrences     INTEGER NOT NULL DEFAULT 1 CHECK (occurrences >= 1),
    first_seen_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    resolved_by     TEXT NOT NULL DEFAULT '',
    resolved_at     TIMESTAMPTZ,
    resolution_note TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- v73 (F-L13): workers report blindspots with truthful provenance; the original
-- CHECK had no worker bucket so record_blindspot rewrote worker -> planner.
-- Re-create the constraint idempotently on existing v72 databases so they gain it.
ALTER TABLE rsi_blindspots DROP CONSTRAINT IF EXISTS rsi_blindspots_source_check;
ALTER TABLE rsi_blindspots ADD CONSTRAINT rsi_blindspots_source_check CHECK (source IN ('dreamer','reviewer','planner','worker','conflict','edge','operator'));
CREATE INDEX IF NOT EXISTS idx_rsi_blindspots_status ON rsi_blindspots(status, last_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_rsi_blindspots_task ON rsi_blindspots(task_id);
DROP TRIGGER IF EXISTS trg_rsi_blindspots_upd ON rsi_blindspots;
CREATE TRIGGER trg_rsi_blindspots_upd BEFORE UPDATE ON rsi_blindspots
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- 4) KB usage counters/status (existing rows become active, usage 0).
ALTER TABLE kb_entries ADD COLUMN IF NOT EXISTS usage_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE kb_entries ADD COLUMN IF NOT EXISTS last_used_at TIMESTAMPTZ;
ALTER TABLE kb_entries ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'active';
ALTER TABLE kb_entries ADD COLUMN IF NOT EXISTS retired_at TIMESTAMPTZ;
ALTER TABLE kb_entries ADD COLUMN IF NOT EXISTS retired_by TEXT NOT NULL DEFAULT '';
ALTER TABLE kb_entries ADD COLUMN IF NOT EXISTS retirement_reason TEXT NOT NULL DEFAULT '';
ALTER TABLE kb_entries ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT now();
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid='kb_entries'::regclass AND conname='ck_kb_entries_status') THEN
        ALTER TABLE kb_entries ADD CONSTRAINT ck_kb_entries_status CHECK (status IN ('active','retired'));
    END IF;
END $$;
DROP TRIGGER IF EXISTS trg_kb_entries_upd ON kb_entries;
CREATE TRIGGER trg_kb_entries_upd BEFORE UPDATE ON kb_entries
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS kb_usage (
    id                BIGSERIAL PRIMARY KEY,
    kb_id             BIGINT NOT NULL REFERENCES kb_entries(id) ON DELETE CASCADE,
    task_id           BIGINT REFERENCES tasks(id) ON DELETE SET NULL,
    exploration_id    BIGINT,
    agent_key         TEXT NOT NULL DEFAULT '',
    event_kind        TEXT NOT NULL CHECK (event_kind IN ('search_hit','explicit_use')),
    query_fingerprint TEXT NOT NULL DEFAULT '',
    score             DOUBLE PRECISION NOT NULL DEFAULT 0,
    outcome           TEXT NOT NULL DEFAULT '',
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_kb_usage_kb ON kb_usage(kb_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_kb_usage_task ON kb_usage(task_id);

-- 5) Legislation lifecycle: dismiss / expiry / rollback with applied KB retirement.
ALTER TABLE legislation_proposals ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;
ALTER TABLE legislation_proposals ADD COLUMN IF NOT EXISTS applied_at TIMESTAMPTZ;
ALTER TABLE legislation_proposals ADD COLUMN IF NOT EXISTS applied_by TEXT NOT NULL DEFAULT '';
ALTER TABLE legislation_proposals ADD COLUMN IF NOT EXISTS dismissed_at TIMESTAMPTZ;
ALTER TABLE legislation_proposals ADD COLUMN IF NOT EXISTS dismissed_by TEXT NOT NULL DEFAULT '';
ALTER TABLE legislation_proposals ADD COLUMN IF NOT EXISTS dismiss_reason TEXT NOT NULL DEFAULT '';
ALTER TABLE legislation_proposals ADD COLUMN IF NOT EXISTS rolled_back_at TIMESTAMPTZ;
ALTER TABLE legislation_proposals ADD COLUMN IF NOT EXISTS rolled_back_by TEXT NOT NULL DEFAULT '';
ALTER TABLE legislation_proposals ADD COLUMN IF NOT EXISTS rollback_reason TEXT NOT NULL DEFAULT '';
ALTER TABLE legislation_proposals ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT now();
DO $$
DECLARE cname text;
BEGIN
    FOR cname IN
        SELECT conname FROM pg_constraint
        WHERE conrelid = 'legislation_proposals'::regclass AND contype = 'c'
          AND pg_get_constraintdef(oid) LIKE '%status%'
          AND pg_get_constraintdef(oid) NOT LIKE '%rolled_back%'
    LOOP
        EXECUTE 'ALTER TABLE legislation_proposals DROP CONSTRAINT ' || quote_ident(cname);
    END LOOP;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid='legislation_proposals'::regclass AND conname='ck_legislation_status') THEN
        ALTER TABLE legislation_proposals ADD CONSTRAINT ck_legislation_status
            CHECK (status IN ('pending','applied','dismissed','expired','rolled_back'));
    END IF;
END $$;
DROP TRIGGER IF EXISTS trg_legislation_proposals_upd ON legislation_proposals;
CREATE TRIGGER trg_legislation_proposals_upd BEFORE UPDATE ON legislation_proposals
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
CREATE INDEX IF NOT EXISTS idx_legislation_expiry ON legislation_proposals(status, expires_at) WHERE expires_at IS NOT NULL;

-- 6) Target-learning scoping (existing rows stay task-scoped; company_id backfilled
-- from the owning task for provenance but scope_kind remains 'task').
ALTER TABLE target_learnings ADD COLUMN IF NOT EXISTS scope_kind TEXT NOT NULL DEFAULT 'task';
ALTER TABLE target_learnings ADD COLUMN IF NOT EXISTS company_id BIGINT REFERENCES companies(id) ON DELETE SET NULL;
ALTER TABLE target_learnings ADD COLUMN IF NOT EXISTS program_id BIGINT REFERENCES bounty_programs(id) ON DELETE SET NULL;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid='target_learnings'::regclass AND conname='ck_target_learnings_scope_kind') THEN
        ALTER TABLE target_learnings ADD CONSTRAINT ck_target_learnings_scope_kind
            CHECK (scope_kind IN ('task','company','program'));
    END IF;
END $$;
UPDATE target_learnings l SET company_id = t.company_id
FROM tasks t WHERE l.task_id = t.id AND l.company_id IS NULL AND t.company_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_target_learnings_company ON target_learnings(company_id, status) WHERE company_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_target_learnings_program ON target_learnings(program_id, status) WHERE program_id IS NOT NULL;

-- =====================================================================
-- RSI experiment value, VOI, and enforced budgets (schema v66).
-- =====================================================================
ALTER TABLE hypotheses ADD COLUMN IF NOT EXISTS falsifier TEXT NOT NULL DEFAULT '';
ALTER TABLE hypotheses ADD COLUMN IF NOT EXISTS question_key TEXT NOT NULL DEFAULT '';
ALTER TABLE hypotheses ADD COLUMN IF NOT EXISTS predicted_outcome TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_hypotheses_question_key ON hypotheses(question_key) WHERE question_key <> '';

ALTER TABLE exploration_nodes ADD COLUMN IF NOT EXISTS voi_score DOUBLE PRECISION NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS idx_expnodes_frontier_score
    ON exploration_nodes(exploration_id, (ev_score + voi_score) DESC)
    WHERE kind='intent' AND state='open';

CREATE TABLE IF NOT EXISTS task_budgets (
    task_id        BIGINT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    max_intents    INTEGER NOT NULL DEFAULT 0 CHECK (max_intents >= 0),
    max_cost_usd   DOUBLE PRECISION NOT NULL DEFAULT 0 CHECK (max_cost_usd >= 0),
    max_tool_calls INTEGER NOT NULL DEFAULT 0 CHECK (max_tool_calls >= 0),
    max_wall_seconds INTEGER NOT NULL DEFAULT 0 CHECK (max_wall_seconds >= 0),
    updated_by     TEXT NOT NULL DEFAULT '',
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS budget_reservations (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    intent_id   BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    goal_id     BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    kind        TEXT NOT NULL CHECK (kind IN ('intent','cost_usd','tool_call','wall_seconds')),
    amount      DOUBLE PRECISION NOT NULL DEFAULT 0 CHECK (amount >= 0),
    state       TEXT NOT NULL DEFAULT 'reserved' CHECK (state IN ('reserved','consumed','released')),
    reason      TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    settled_at  TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_budget_reservations_task_state ON budget_reservations(task_id, state);
CREATE INDEX IF NOT EXISTS idx_budget_reservations_intent ON budget_reservations(intent_id);
CREATE INDEX IF NOT EXISTS idx_budget_reservations_goal ON budget_reservations(task_id, goal_id, state) WHERE goal_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS rsi_experiment_outcomes (
    id                BIGSERIAL PRIMARY KEY,
    intent_id         BIGINT NOT NULL UNIQUE REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    task_id           BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    hypothesis_ids    BIGINT[] NOT NULL DEFAULT '{}',
    expected_outcome  JSONB NOT NULL DEFAULT '{}'::jsonb,
    actual_outcome    JSONB NOT NULL DEFAULT '{}'::jsonb,
    expected_value    DOUBLE PRECISION NOT NULL DEFAULT 0,
    voi_score         DOUBLE PRECISION NOT NULL DEFAULT 0,
    actual_cost_usd   DOUBLE PRECISION NOT NULL DEFAULT 0,
    calibration_signal DOUBLE PRECISION NOT NULL DEFAULT 0,
    status            TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','settled')),
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    settled_at        TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_rsi_experiment_outcomes_task ON rsi_experiment_outcomes(task_id, status, id DESC);

-- =====================================================================
-- RSI lesson/skill usage feedback (schema v67).
-- =====================================================================
ALTER TABLE rsi_lesson_usage ADD COLUMN IF NOT EXISTS first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now();
ALTER TABLE rsi_lesson_usage ADD COLUMN IF NOT EXISTS last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now();
ALTER TABLE rsi_lesson_usage ADD COLUMN IF NOT EXISTS selection_rank INTEGER NOT NULL DEFAULT 0;
ALTER TABLE rsi_lesson_usage ADD COLUMN IF NOT EXISTS relevance_score DOUBLE PRECISION NOT NULL DEFAULT 0;
ALTER TABLE rsi_lesson_usage ADD COLUMN IF NOT EXISTS selection_basis TEXT NOT NULL DEFAULT '';
ALTER TABLE rsi_lesson_usage ADD COLUMN IF NOT EXISTS injected BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE rsi_lesson_usage ADD COLUMN IF NOT EXISTS used BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE rsi_lesson_usage ADD COLUMN IF NOT EXISTS outcome TEXT NOT NULL DEFAULT '';
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid='rsi_lesson_usage'::regclass AND conname='ck_rsi_lesson_usage_outcome') THEN
        ALTER TABLE rsi_lesson_usage ADD CONSTRAINT ck_rsi_lesson_usage_outcome
            CHECK (outcome IN ('','improved','neutral','adverse','unknown'));
    END IF;
END $$;
ALTER TABLE rsi_lesson_usage ADD COLUMN IF NOT EXISTS outcome_ref_kind TEXT NOT NULL DEFAULT '';
ALTER TABLE rsi_lesson_usage ADD COLUMN IF NOT EXISTS outcome_ref_id BIGINT;
ALTER TABLE rsi_lesson_usage ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT now();
UPDATE rsi_lesson_usage u SET first_seen_at=u.shown_at, last_seen_at=u.shown_at, injected=(u.mode='inject') WHERE u.shown_at IS NOT NULL;
DROP TRIGGER IF EXISTS trg_rsi_lesson_usage_upd ON rsi_lesson_usage;
CREATE TRIGGER trg_rsi_lesson_usage_upd BEFORE UPDATE ON rsi_lesson_usage
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

ALTER TABLE rsi_lessons ADD COLUMN IF NOT EXISTS retired_reason TEXT NOT NULL DEFAULT '';
ALTER TABLE rsi_lessons ADD COLUMN IF NOT EXISTS retired_by TEXT NOT NULL DEFAULT '';
-- F-L01/F-L08: existing rows keep their previous baseline (updated_at). The
-- nullable add + backfill + SET NOT NULL also handles databases upgraded from
-- schema 70 and fresh installs (where CREATE TABLE already has the column).
ALTER TABLE rsi_lessons ADD COLUMN IF NOT EXISTS feedback_baseline_at TIMESTAMPTZ;
UPDATE rsi_lessons SET feedback_baseline_at=updated_at WHERE feedback_baseline_at IS NULL;
ALTER TABLE rsi_lessons ALTER COLUMN feedback_baseline_at SET DEFAULT now();
ALTER TABLE rsi_lessons ALTER COLUMN feedback_baseline_at SET NOT NULL;

CREATE TABLE IF NOT EXISTS skill_routing_decisions (
    id                  BIGSERIAL PRIMARY KEY,
    task_id             BIGINT REFERENCES tasks(id) ON DELETE SET NULL,
    exploration_id      BIGINT,
    intent_id           BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    agent_key           TEXT NOT NULL DEFAULT '',
    context_fingerprint TEXT NOT NULL DEFAULT '',
    selected_skills     JSONB NOT NULL DEFAULT '[]'::jsonb,
    rejected_skills     JSONB NOT NULL DEFAULT '[]'::jsonb,
    outcome             TEXT NOT NULL DEFAULT '',
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_skill_routing_decisions_task ON skill_routing_decisions(task_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_skill_routing_decisions_context ON skill_routing_decisions(context_fingerprint);
DROP TRIGGER IF EXISTS trg_skill_routing_decisions_upd ON skill_routing_decisions;
CREATE TRIGGER trg_skill_routing_decisions_upd BEFORE UPDATE ON skill_routing_decisions
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

ALTER TABLE skill_usage ADD COLUMN IF NOT EXISTS decision_id BIGINT REFERENCES skill_routing_decisions(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_skill_usage_decision ON skill_usage(decision_id) WHERE decision_id IS NOT NULL;

-- =====================================================================
-- RSI hardening: edge classification, risk tiers, critic, cold-review binding
-- and retest downgrade propagation (schema v68).
-- =====================================================================
ALTER TABLE surface_access_state ADD COLUMN IF NOT EXISTS edge_category TEXT NOT NULL DEFAULT '';
ALTER TABLE surface_access_state ADD COLUMN IF NOT EXISTS edge_cause TEXT NOT NULL DEFAULT '';
ALTER TABLE surface_access_state ADD COLUMN IF NOT EXISTS terminal_cause TEXT NOT NULL DEFAULT '';
ALTER TABLE surface_access_state ADD COLUMN IF NOT EXISTS next_action TEXT NOT NULL DEFAULT '';
ALTER TABLE surface_access_state ADD COLUMN IF NOT EXISTS rule_id TEXT NOT NULL DEFAULT '';
ALTER TABLE surface_access_state ADD COLUMN IF NOT EXISTS classified_at TIMESTAMPTZ;
CREATE INDEX IF NOT EXISTS idx_surface_access_edge ON surface_access_state(task_id, edge_category, classified_at DESC);

ALTER TABLE hypotheses DROP CONSTRAINT IF EXISTS hypotheses_terminal_cause_check;
ALTER TABLE hypotheses ADD CONSTRAINT hypotheses_terminal_cause_check
    CHECK (terminal_cause IN ('','clean_negative','waf_filtered','auth_expired','rate_limited','tool_error','budget_exhausted','finding_filed','edge_rate_limited','edge_challenge','edge_soft_404','edge_waf_block','edge_gateway_error','edge_timeout','edge_ambiguous','genuine','needs_source'));

ALTER TABLE findings ADD COLUMN IF NOT EXISTS risk_tier TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS cold_accepted_evidence_version BIGINT NOT NULL DEFAULT 0;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS cold_accepted_packet_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS cold_accepted_at TIMESTAMPTZ;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid='findings'::regclass AND conname='ck_findings_risk_tier') THEN
        ALTER TABLE findings ADD CONSTRAINT ck_findings_risk_tier CHECK (risk_tier IN ('','R0','R1','R2','R3','R4'));
    END IF;
END $$;
CREATE INDEX IF NOT EXISTS idx_findings_risk_tier ON findings(risk_tier, created_at DESC);

ALTER TABLE finding_retests ADD COLUMN IF NOT EXISTS downgrade_applied BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE finding_retests ADD COLUMN IF NOT EXISTS previous_finding_status TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS finding_critic_reviews (
    id              BIGSERIAL PRIMARY KEY,
    finding_id      BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    task_id         BIGINT REFERENCES tasks(id) ON DELETE SET NULL,
    trigger         TEXT NOT NULL CHECK (trigger IN ('counterevidence','contradiction','retest_downgrade','post_accept_evidence','operator','periodic')),
    evidence_version BIGINT NOT NULL DEFAULT 0,
    verdict         TEXT NOT NULL CHECK (verdict IN ('upheld','downgrade','overturn','blocked')),
    previous_status TEXT NOT NULL DEFAULT '',
    new_status      TEXT NOT NULL DEFAULT '',
    evidence        JSONB NOT NULL DEFAULT '{}'::jsonb,
    reason          TEXT NOT NULL DEFAULT '',
    actor           TEXT NOT NULL DEFAULT '',
    mode            TEXT NOT NULL DEFAULT 'shadow' CHECK (mode IN ('off','shadow','on')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_finding_critic_reviews_finding ON finding_critic_reviews(finding_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_finding_critic_reviews_task ON finding_critic_reviews(task_id, created_at DESC);
DROP INDEX IF EXISTS uq_finding_critic_reviews_trigger;
CREATE UNIQUE INDEX uq_finding_critic_reviews_trigger
    ON finding_critic_reviews(finding_id, trigger, evidence_version, mode)
    WHERE verdict <> 'blocked' AND trigger <> 'operator';

-- =====================================================================
-- RSI Evolution Center / operating cadence (schema v69).
-- =====================================================================
CREATE TABLE IF NOT EXISTS rsi_schedules (
    id             BIGSERIAL PRIMARY KEY,
    name           TEXT NOT NULL CHECK (name <> ''),
    kind           TEXT NOT NULL DEFAULT 'capability_snapshot'
                   CHECK (kind IN ('capability_snapshot','alert_eval','metric_recompute')),
    cadence        TEXT NOT NULL CHECK (cadence IN ('daily','weekly')),
    at_time        TEXT NOT NULL DEFAULT '00:00' CHECK (at_time ~ '^([01][0-9]|2[0-3]):[0-5][0-9]$'),
    day_of_week    INTEGER NOT NULL DEFAULT 0 CHECK (day_of_week BETWEEN 0 AND 6),
    timezone       TEXT NOT NULL DEFAULT 'UTC',
    window_days    INTEGER NOT NULL DEFAULT 1 CHECK (window_days BETWEEN 1 AND 90),
    enabled        BOOLEAN NOT NULL DEFAULT false,
    last_run_at    TIMESTAMPTZ,
    next_run_at    TIMESTAMPTZ,
    last_error     TEXT NOT NULL DEFAULT '',
    created_by     TEXT NOT NULL DEFAULT '',
    updated_by     TEXT NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_rsi_schedules_due ON rsi_schedules(enabled, next_run_at) WHERE enabled;
DROP TRIGGER IF EXISTS trg_rsi_schedules_upd ON rsi_schedules;
CREATE TRIGGER trg_rsi_schedules_upd BEFORE UPDATE ON rsi_schedules FOR EACH ROW EXECUTE FUNCTION set_updated_at();

ALTER TABLE rsi_capability_snapshots ADD COLUMN IF NOT EXISTS schedule_id BIGINT REFERENCES rsi_schedules(id) ON DELETE SET NULL;
ALTER TABLE rsi_capability_snapshots ADD COLUMN IF NOT EXISTS window_key TEXT NOT NULL DEFAULT '';
ALTER TABLE rsi_capability_snapshots ADD COLUMN IF NOT EXISTS trigger TEXT NOT NULL DEFAULT 'manual' CHECK (trigger IN ('manual','schedule','retry','api'));
DROP INDEX IF EXISTS uq_rsi_capability_snapshots_schedule_window;
CREATE UNIQUE INDEX uq_rsi_capability_snapshots_schedule_window
    ON rsi_capability_snapshots(schedule_id, window_key)
    WHERE schedule_id IS NOT NULL AND window_key <> '';

CREATE TABLE IF NOT EXISTS rsi_alert_rules (
    id               BIGSERIAL PRIMARY KEY,
    name             TEXT NOT NULL CHECK (name <> ''),
    kind             TEXT NOT NULL CHECK (kind IN ('capability_drop','rollback','evaluation_regressed','budget_exhausted','schedule_failed','task_failed')),
    severity         TEXT NOT NULL DEFAULT 'warning' CHECK (severity IN ('info','warning','critical')),
    config           JSONB NOT NULL DEFAULT '{}'::jsonb,
    cooldown_seconds INTEGER NOT NULL DEFAULT 3600 CHECK (cooldown_seconds BETWEEN 0 AND 86400),
    channel_ids      BIGINT[] NOT NULL DEFAULT '{}',
    enabled          BOOLEAN NOT NULL DEFAULT false,
    created_by       TEXT NOT NULL DEFAULT '',
    updated_by       TEXT NOT NULL DEFAULT '',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
DROP TRIGGER IF EXISTS trg_rsi_alert_rules_upd ON rsi_alert_rules;
CREATE TRIGGER trg_rsi_alert_rules_upd BEFORE UPDATE ON rsi_alert_rules FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS rsi_alert_events (
    id                   BIGSERIAL PRIMARY KEY,
    rule_id              BIGINT NOT NULL REFERENCES rsi_alert_rules(id) ON DELETE CASCADE,
    dedupe_key           TEXT NOT NULL CHECK (dedupe_key <> ''),
    severity             TEXT NOT NULL DEFAULT 'warning' CHECK (severity IN ('info','warning','critical')),
    status               TEXT NOT NULL DEFAULT 'firing' CHECK (status IN ('firing','resolved')),
    context              JSONB NOT NULL DEFAULT '{}'::jsonb,
    first_fired_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_fired_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    resolved_at          TIMESTAMPTZ,
    notification_status  TEXT NOT NULL DEFAULT 'pending' CHECK (notification_status IN ('pending','sent','failed','skipped')),
    notification_error   TEXT NOT NULL DEFAULT '',
    delivery_attempts    INTEGER NOT NULL DEFAULT 0 CHECK (delivery_attempts >= 0),
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT now()
);
DROP INDEX IF EXISTS uq_rsi_alert_events_firing;
CREATE UNIQUE INDEX uq_rsi_alert_events_firing ON rsi_alert_events(rule_id, dedupe_key) WHERE status = 'firing';
CREATE INDEX IF NOT EXISTS idx_rsi_alert_events_status ON rsi_alert_events(status, last_fired_at DESC);
DROP TRIGGER IF EXISTS trg_rsi_alert_events_upd ON rsi_alert_events;
CREATE TRIGGER trg_rsi_alert_events_upd BEFORE UPDATE ON rsi_alert_events FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- Per-channel RSI alert delivery state (schema v70). A notification channel
-- that already accepted an event is never sent the same event again when the
-- multi-channel fan-out retries the still-failed channels. The row is durable
-- so a process restart or operator retry preserves which channels succeeded.
-- Refiring an existing event resets these rows as a fresh delivery cycle.
CREATE TABLE IF NOT EXISTS rsi_alert_event_deliveries (
    event_id     BIGINT NOT NULL REFERENCES rsi_alert_events(id) ON DELETE CASCADE,
    channel_id   BIGINT NOT NULL REFERENCES notification_channels(id) ON DELETE CASCADE,
    status       TEXT NOT NULL CHECK (status IN ('sent','failed','skipped')),
    attempts     INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    last_error   TEXT NOT NULL DEFAULT '',
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (event_id, channel_id)
);
CREATE INDEX IF NOT EXISTS idx_rsi_alert_event_deliveries_channel
    ON rsi_alert_event_deliveries(channel_id);

CREATE TABLE IF NOT EXISTS rsi_metric_definitions (
    metric_key   TEXT PRIMARY KEY CHECK (metric_key <> ''),
    display_name TEXT NOT NULL CHECK (display_name <> ''),
    description  TEXT NOT NULL DEFAULT '',
    numerator    TEXT NOT NULL DEFAULT '',
    denominator  TEXT NOT NULL DEFAULT '',
    window_rule  TEXT NOT NULL DEFAULT 'window',
    version      INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- =====================================================================
-- Lesson outcome precedence (schema v72; F-L02/OPS-04).
--
-- A task may own several findings. rsi_task_finding_outcomes holds the latest
-- authoritative outcome recorded for each finding of a task, so a correction
-- to one finding replaces only that finding's state. The task-level
-- rsi_lesson_usage row is then recomputed from every finding: any final
-- adverse disposition dominates improved, provisional adverse outcomes
-- (inconclusive retest / critic downgrade pending review) are recorded but
-- never counted toward retirement or ranking, and pending triage states are
-- neutral rather than failures. A finding disposition always supersedes the
-- coarse task_terminal fallback.
-- =====================================================================
CREATE TABLE IF NOT EXISTS rsi_task_finding_outcomes (
    task_id     BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    finding_id  BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    outcome     TEXT NOT NULL CHECK (outcome IN ('improved','neutral','adverse','unknown')),
    provisional BOOLEAN NOT NULL DEFAULT false,
    ref_kind    TEXT NOT NULL CHECK (ref_kind <> ''),
    ref_id      BIGINT,
    actor       TEXT NOT NULL DEFAULT '',
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (task_id, finding_id)
);
CREATE INDEX IF NOT EXISTS idx_rsi_task_finding_outcomes_finding
    ON rsi_task_finding_outcomes(finding_id);

ALTER TABLE rsi_lesson_usage ADD COLUMN IF NOT EXISTS outcome_provisional BOOLEAN NOT NULL DEFAULT false;

-- =====================================================================
-- Structured triage CVSS v3.1 record (schema v75).
-- One row per finding: the triager's CVSS vector/score/band and reasoning,
-- the reported severity it was compared against, and the delta between them.
-- =====================================================================
CREATE TABLE IF NOT EXISTS finding_cvss (
    finding_id        BIGINT PRIMARY KEY REFERENCES findings(id) ON DELETE CASCADE,
    vector            TEXT NOT NULL DEFAULT '',
    score             DOUBLE PRECISION NOT NULL DEFAULT 0,
    band              TEXT NOT NULL DEFAULT '',
    reasoning         TEXT NOT NULL DEFAULT '',
    reported_severity TEXT NOT NULL DEFAULT '',
    delta             TEXT NOT NULL DEFAULT '',
    actor             TEXT NOT NULL DEFAULT '',
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- =====================================================================
-- Proof-gated per-method/actor coverage frontier (schema v79).
-- Cells materialize canonical routes x risk areas x HTTP method x actor.
-- A clean/ruled-out outcome closes a cell only with a recorded exchange
-- matching host+path+method (or a reported finding for vulnerable/waived).
-- =====================================================================
CREATE TABLE IF NOT EXISTS coverage_frontier (
    id                          BIGSERIAL PRIMARY KEY,
    task_id                     BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    surface                     TEXT NOT NULL,
    risk_area                   TEXT NOT NULL,
    method                      TEXT NOT NULL DEFAULT '',
    actor                       TEXT NOT NULL DEFAULT '',
    state                       TEXT NOT NULL DEFAULT 'untested'
                                CHECK (state IN ('untested','running','verified_clean','vulnerable','waived','out_of_scope')),
    intent_id                   BIGINT,
    evidence                    TEXT NOT NULL DEFAULT '',
    proof_exchange_ids          JSONB NOT NULL DEFAULT '[]'::jsonb,
    waiver_reason               TEXT NOT NULL DEFAULT '',
    waived_by                   TEXT NOT NULL DEFAULT '',
    stagnation_count            INTEGER NOT NULL DEFAULT 0,
    last_stagnation_exchange_id TEXT NOT NULL DEFAULT '',
    last_stagnation_at          TIMESTAMPTZ,
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, surface, risk_area, method, actor)
);
CREATE INDEX IF NOT EXISTS idx_coverage_frontier_task_state ON coverage_frontier(task_id, state);
CREATE INDEX IF NOT EXISTS idx_coverage_frontier_task_risk ON coverage_frontier(task_id, risk_area, state);

-- =====================================================================
-- Lease-scoped operator browser takeover (schema v80).
-- A non-released row blocks agent browser actions for its lease and holds
-- the explicit operator handoff state. released rows are terminal history.
-- =====================================================================
CREATE TABLE IF NOT EXISTS browser_takeovers (
    id                  BIGSERIAL PRIMARY KEY,
    lease_id            BIGINT NOT NULL REFERENCES browser_leases(id) ON DELETE CASCADE,
    task_id             BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    operator            TEXT NOT NULL,
    state               TEXT NOT NULL
                        CHECK (state IN ('operator_paused','operator_controlled','releasing','interrupted','blocked','released')),
    started_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_activity_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    idle_deadline_at    TIMESTAMPTZ NOT NULL,
    max_deadline_at     TIMESTAMPTZ NOT NULL,
    ended_at            TIMESTAMPTZ,
    end_reason          TEXT NOT NULL DEFAULT '',
    checkpoint_seq      INTEGER,
    checkpoint_status   TEXT NOT NULL DEFAULT 'none'
                        CHECK (checkpoint_status IN ('none','pending','verified','failed')),
    checkpoint_error    TEXT NOT NULL DEFAULT '',
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_browser_takeovers_active
    ON browser_takeovers(lease_id) WHERE state <> 'released';
CREATE INDEX IF NOT EXISTS idx_browser_takeovers_task_lease
    ON browser_takeovers(task_id, lease_id, state);
CREATE INDEX IF NOT EXISTS idx_browser_takeovers_idle
    ON browser_takeovers(state, idle_deadline_at) WHERE state <> 'released';
CREATE INDEX IF NOT EXISTS idx_browser_takeovers_max
    ON browser_takeovers(state, max_deadline_at) WHERE state <> 'released';

CREATE TABLE IF NOT EXISTS browser_takeover_events (
    id           BIGSERIAL PRIMARY KEY,
    takeover_id  BIGINT NOT NULL REFERENCES browser_takeovers(id) ON DELETE CASCADE,
    lease_id     BIGINT NOT NULL,
    task_id      BIGINT NOT NULL,
    actor        TEXT NOT NULL,
    event        TEXT NOT NULL,
    prior_state  TEXT NOT NULL DEFAULT '',
    new_state    TEXT NOT NULL DEFAULT '',
    reason       TEXT NOT NULL DEFAULT '',
    outcome      TEXT NOT NULL DEFAULT '',
    metadata     JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_browser_takeover_events_takeover
    ON browser_takeover_events(takeover_id, id);
CREATE INDEX IF NOT EXISTS idx_browser_takeover_events_task_lease
    ON browser_takeover_events(task_id, lease_id, id);

-- =====================================================================
-- Z. Runtime-created tables: schema ledger + LLM metering/recording
-- =====================================================================
-- These were historically created only by Go startup helpers. They are part
-- of schema.sql now so a plain "psql < schema.sql" install is complete and
-- the schema checksum covers their DDL. The Go ensure helpers remain
-- idempotent compatibility paths for scratch/legacy setup.

CREATE TABLE IF NOT EXISTS schema_migrations (
    version    BIGINT PRIMARY KEY,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    checksum   TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS llm_usage (
    id             BIGSERIAL PRIMARY KEY,
    ts             TIMESTAMPTZ NOT NULL DEFAULT now(),
    task_id        TEXT,
    exploration_id BIGINT,
    worker         TEXT,
    model          TEXT,
    profile_name   TEXT,
    latency_ms     INTEGER,
    input_tokens   INTEGER NOT NULL DEFAULT 0,
    output_tokens  INTEGER NOT NULL DEFAULT 0,
    cache_read     INTEGER NOT NULL DEFAULT 0,
    cache_write    INTEGER NOT NULL DEFAULT 0,
    status         TEXT,
    session_id     TEXT,
    actual_model   TEXT,
    generation_id  TEXT,
    cost_usd       NUMERIC(18,8),
    cost_source    TEXT
);
CREATE INDEX IF NOT EXISTS idx_llm_usage_task ON llm_usage(task_id);
CREATE INDEX IF NOT EXISTS idx_llm_usage_model ON llm_usage(task_id, model);
CREATE INDEX IF NOT EXISTS idx_llm_usage_exp ON llm_usage(exploration_id);
CREATE INDEX IF NOT EXISTS idx_llm_usage_session ON llm_usage(task_id, session_id);

CREATE TABLE IF NOT EXISTS llm_records (
    id            BIGSERIAL PRIMARY KEY,
    ts            TIMESTAMPTZ DEFAULT now(),
    model         TEXT,
    profile_name  TEXT,
    session_id    TEXT,
    task_id       TEXT,
    worker        TEXT,
    latency_ms    INTEGER,
    input_tokens  INTEGER,
    output_tokens INTEGER,
    cache_read    INTEGER,
    cache_write   INTEGER,
    status        TEXT,
    error         TEXT,
    request_body  TEXT,
    response_body TEXT,
    raw_request   TEXT,
    raw_response  TEXT
);
CREATE INDEX IF NOT EXISTS idx_llm_records_ts ON llm_records(ts);
CREATE INDEX IF NOT EXISTS idx_llm_records_session ON llm_records(session_id);
CREATE INDEX IF NOT EXISTS idx_llm_records_task_id ON llm_records(task_id);

-- =====================================================================
-- Y. SMS inbox (Photon, read-only inbound)
-- =====================================================================
-- Accounts hold provider coordinates only; the Photon API key lives sealed
-- in settings. Message bodies are encrypted at rest when a master key is
-- configured. Bindings lease one account to one task at a time.
CREATE TABLE IF NOT EXISTS sms_accounts (
    id              BIGSERIAL PRIMARY KEY,
    provider        TEXT NOT NULL DEFAULT 'photon' CHECK (provider IN ('photon')),
    label           TEXT NOT NULL,
    phone_e164      TEXT NOT NULL DEFAULT '',
    project_id      TEXT NOT NULL,
    resource_id     TEXT NOT NULL,
    enabled         BOOLEAN NOT NULL DEFAULT true,
    last_sync_at    TIMESTAMPTZ,
    last_sync_error TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (provider, project_id, resource_id)
);
DROP TRIGGER IF EXISTS trg_sms_accounts_upd ON sms_accounts;
CREATE TRIGGER trg_sms_accounts_upd BEFORE UPDATE ON sms_accounts
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS sms_messages (
    id                  BIGSERIAL PRIMARY KEY,
    account_id          BIGINT NOT NULL REFERENCES sms_accounts(id) ON DELETE CASCADE,
    provider_msg_id     TEXT NOT NULL,
    platform            TEXT NOT NULL DEFAULT 'sms',
    direction           TEXT NOT NULL CHECK (direction IN ('received', 'sent')),
    sender              TEXT NOT NULL DEFAULT '',
    recipient           TEXT NOT NULL DEFAULT '',
    body                TEXT NOT NULL DEFAULT '',
    content_type        TEXT NOT NULL DEFAULT 'text',
    status              TEXT NOT NULL DEFAULT '',
    thread_id           TEXT NOT NULL DEFAULT '',
    provider_created_at TIMESTAMPTZ,
    received_at         TIMESTAMPTZ,
    fetched_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (account_id, provider_msg_id)
);
CREATE INDEX IF NOT EXISTS idx_sms_messages_account_received
    ON sms_messages(account_id, received_at DESC NULLS LAST, id DESC);
CREATE INDEX IF NOT EXISTS idx_sms_messages_account_id
    ON sms_messages(account_id, id);

CREATE TABLE IF NOT EXISTS sms_task_bindings (
    id          BIGSERIAL PRIMARY KEY,
    account_id  BIGINT NOT NULL REFERENCES sms_accounts(id) ON DELETE CASCADE,
    task_id     BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    owner       TEXT NOT NULL DEFAULT '',
    expires_at  TIMESTAMPTZ NOT NULL,
    released_at TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_sms_task_bindings_active_account
    ON sms_task_bindings(account_id) WHERE released_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_sms_task_bindings_task
    ON sms_task_bindings(task_id, released_at, expires_at);

-- =====================================================================
-- X. Self-hosted Browser API (schema v85)
-- Accounts are browser logins; profiles are independent persistent browser
-- identities; sessions hold the single-active-connection profile lock and
-- the per-session CDP traffic counters. Passwords are derived from the
-- server key + password_nonce and are never stored here.
-- =====================================================================
CREATE TABLE IF NOT EXISTS browser_api_accounts (
    id              BIGSERIAL PRIMARY KEY,
    login           TEXT NOT NULL UNIQUE,
    password_nonce  TEXT NOT NULL,
    name            TEXT NOT NULL DEFAULT '',
    proxy_mode      TEXT NOT NULL DEFAULT 'none'
                    CHECK (proxy_mode IN ('none', 'custom_proxy')),
    custom_proxy    JSONB NOT NULL DEFAULT '{}'::jsonb,
    status          TEXT NOT NULL DEFAULT 'active'
                    CHECK (status IN ('active', 'disabled')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
DROP TRIGGER IF EXISTS trg_browser_api_accounts_upd ON browser_api_accounts;
CREATE TRIGGER trg_browser_api_accounts_upd BEFORE UPDATE ON browser_api_accounts
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS browser_api_profiles (
    id                BIGSERIAL PRIMARY KEY,
    account_id        BIGINT NOT NULL REFERENCES browser_api_accounts(id) ON DELETE CASCADE,
    profile_id        TEXT NOT NULL,
    name              TEXT NOT NULL DEFAULT '',
    is_default        BOOLEAN NOT NULL DEFAULT false,
    proxy_mode        TEXT NOT NULL DEFAULT 'inherit'
                      CHECK (proxy_mode IN ('inherit', 'none', 'custom_proxy')),
    custom_proxy      JSONB NOT NULL DEFAULT '{}'::jsonb,
    country           TEXT NOT NULL DEFAULT '',
    timezone          TEXT NOT NULL DEFAULT '',
    geolocation       TEXT NOT NULL DEFAULT '',
    fingerprint_seed  BIGINT,
    platform          TEXT NOT NULL DEFAULT '',
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at      TIMESTAMPTZ,
    cdp_bytes_in      BIGINT NOT NULL DEFAULT 0,
    cdp_bytes_out     BIGINT NOT NULL DEFAULT 0,
    request_count     BIGINT NOT NULL DEFAULT 0,
    UNIQUE (account_id, profile_id),
    CHECK (profile_id ~ '^[A-Za-z0-9_]{1,64}$')
);
CREATE INDEX IF NOT EXISTS idx_browser_api_profiles_account
    ON browser_api_profiles(account_id, id);
DROP TRIGGER IF EXISTS trg_browser_api_profiles_upd ON browser_api_profiles;
CREATE TRIGGER trg_browser_api_profiles_upd BEFORE UPDATE ON browser_api_profiles
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS browser_api_sessions (
    id              BIGSERIAL PRIMARY KEY,
    account_id      BIGINT NOT NULL REFERENCES browser_api_accounts(id) ON DELETE CASCADE,
    profile_id      BIGINT NOT NULL REFERENCES browser_api_profiles(id) ON DELETE CASCADE,
    container_name  TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'starting'
                    CHECK (status IN ('starting', 'active', 'ended', 'expired', 'failed')),
    client_addr     TEXT NOT NULL DEFAULT '',
    started_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at      TIMESTAMPTZ NOT NULL,
    ended_at        TIMESTAMPTZ,
    cdp_bytes_in    BIGINT NOT NULL DEFAULT 0,
    cdp_bytes_out   BIGINT NOT NULL DEFAULT 0,
    request_count   BIGINT NOT NULL DEFAULT 0,
    last_error      TEXT NOT NULL DEFAULT '',
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_browser_api_sessions_live
    ON browser_api_sessions(profile_id) WHERE status IN ('starting', 'active');
CREATE INDEX IF NOT EXISTS idx_browser_api_sessions_account
    ON browser_api_sessions(account_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_browser_api_sessions_profile
    ON browser_api_sessions(profile_id, id DESC);
DROP TRIGGER IF EXISTS trg_browser_api_sessions_upd ON browser_api_sessions;
CREATE TRIGGER trg_browser_api_sessions_upd BEFORE UPDATE ON browser_api_sessions
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
