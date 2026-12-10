-- SentinelGraph: PostgreSQL tables
-- Safe to run more than once (IF NOT EXISTS).

CREATE TABLE IF NOT EXISTS auth_events (
    id          BIGSERIAL PRIMARY KEY,
    dataset     TEXT   NOT NULL,            -- which load it came from, e.g. 'real_sample' or 'synthetic'
    time_s      BIGINT NOT NULL,            -- seconds since the start of the data
    src_user    TEXT   NOT NULL,
    dst_user    TEXT   NOT NULL,
    src_pc      TEXT   NOT NULL,
    dst_pc      TEXT   NOT NULL,
    auth_type   TEXT,                       -- '?' in the source means unknown
    logon_type  TEXT,
    orientation TEXT   NOT NULL,            -- LogOn, LogOff, TGT, TGS, AuthMap
    result      TEXT   NOT NULL CHECK (result IN ('Success', 'Fail'))
);

CREATE TABLE IF NOT EXISTS users (
    user_name  TEXT PRIMARY KEY,            -- e.g. U22@DOM1
    is_machine BOOLEAN NOT NULL             -- true for computer accounts such as C599$@DOM1
);

CREATE TABLE IF NOT EXISTS computers (
    computer_name TEXT PRIMARY KEY          -- e.g. C586
);

CREATE TABLE IF NOT EXISTS alerts (
    id            BIGSERIAL PRIMARY KEY,
    dataset       TEXT NOT NULL,
    rule          TEXT NOT NULL,            -- e.g. failed_login_burst
    entity_type   TEXT NOT NULL CHECK (entity_type IN ('user', 'computer')),
    entity_name   TEXT NOT NULL,
    window_start_s BIGINT,
    window_end_s   BIGINT,
    score         INTEGER NOT NULL CHECK (score BETWEEN 0 AND 100),
    reason        TEXT,
    mitre         TEXT,                     -- e.g. T1110
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);