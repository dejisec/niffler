//! Schema identity and migrations. A niffler v2 database has `application_id = APPLICATION_ID`
//! and `user_version = SCHEMA_VERSION`.

/// "NIFF" in ASCII.
pub const APPLICATION_ID: i32 = 0x4E49_4646;
pub const SCHEMA_VERSION: i64 = 2;

pub(crate) const SCHEMA_V2: &str = r"
CREATE TABLE scans (
    id               INTEGER PRIMARY KEY,
    kind             TEXT    NOT NULL CHECK (kind IN ('recon', 'enumerate', 'scan', 'shell')),
    status           TEXT    NOT NULL DEFAULT 'running'
                     CHECK (status IN ('running', 'completed', 'interrupted', 'failed')),
    targets          TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(targets)),
    settings         TEXT    NOT NULL DEFAULT '{}' CHECK (json_valid(settings)),
    started_at       INTEGER NOT NULL,
    finished_at      INTEGER,
    heartbeat_at     INTEGER NOT NULL,
    owner_host       TEXT    NOT NULL,
    owner_ns         TEXT    NOT NULL DEFAULT '',
    owner_pid        INTEGER NOT NULL,
    owner_nonce      INTEGER NOT NULL,
    swept            INTEGER NOT NULL DEFAULT 0 CHECK (swept IN (0, 1)),
    niffler_version  TEXT    NOT NULL,
    hosts_probed     INTEGER NOT NULL DEFAULT 0,
    exports_found    INTEGER NOT NULL DEFAULT 0,
    files_seen       INTEGER NOT NULL DEFAULT 0,
    files_read       INTEGER NOT NULL DEFAULT 0,
    errors           INTEGER NOT NULL DEFAULT 0,
    findings_written INTEGER NOT NULL DEFAULT 0,
    findings_dropped INTEGER NOT NULL DEFAULT 0,
    stats            TEXT    NOT NULL DEFAULT '{}' CHECK (json_valid(stats)),
    error_message    TEXT
) STRICT;
CREATE INDEX scans_started ON scans(started_at);
CREATE INDEX scans_running ON scans(status) WHERE status = 'running';

CREATE TABLE findings (
    id                    INTEGER PRIMARY KEY,
    host                  TEXT    NOT NULL,
    export                TEXT    NOT NULL,
    path                  TEXT    NOT NULL,
    rule                  TEXT    NOT NULL,
    triage                INTEGER NOT NULL CHECK (triage BETWEEN 0 AND 3),
    triage_override       INTEGER CHECK (triage_override BETWEEN 0 AND 3),
    triage_effective      INTEGER GENERATED ALWAYS AS (coalesce(triage_override, triage)) VIRTUAL,
    matched_pattern       TEXT    NOT NULL,
    context               TEXT,
    match_start           INTEGER,
    match_end             INTEGER,
    evidence_hash         INTEGER,
    evidence_changed_at   INTEGER,
    evidence_changed_scan INTEGER REFERENCES scans(id),
    file_size             INTEGER CHECK (file_size >= 0),
    file_mode             INTEGER,
    file_uid              INTEGER,
    file_gid              INTEGER,
    file_mtime            INTEGER,
    first_seen            INTEGER NOT NULL,
    last_seen             INTEGER NOT NULL,
    first_scan_id         INTEGER NOT NULL REFERENCES scans(id),
    last_scan_id          INTEGER NOT NULL REFERENCES scans(id),
    UNIQUE (host, export, path, rule),
    CHECK ((match_start IS NULL) = (match_end IS NULL))
) STRICT;
CREATE INDEX findings_triage     ON findings(triage_effective);
CREATE INDEX findings_rule       ON findings(rule);
CREATE INDEX findings_last_seen  ON findings(last_seen);
CREATE INDEX findings_first_seen ON findings(first_seen);
CREATE INDEX findings_mtime      ON findings(file_mtime);
CREATE INDEX findings_first_scan ON findings(first_scan_id);

CREATE TABLE finding_scans (
    scan_id    INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    seen_at    INTEGER NOT NULL,
    PRIMARY KEY (scan_id, finding_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX finding_scans_finding ON finding_scans(finding_id);

CREATE TABLE annotations (
    finding_id INTEGER PRIMARY KEY REFERENCES findings(id) ON DELETE CASCADE,
    starred    INTEGER NOT NULL DEFAULT 0 CHECK (starred IN (0, 1)),
    reviewed   INTEGER NOT NULL DEFAULT 0 CHECK (reviewed IN (0, 1)),
    notes      TEXT,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE hosts (
    scan_id      INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    host         TEXT    NOT NULL,
    addr         TEXT,
    portmap      TEXT    NOT NULL,
    nfs_port     TEXT    NOT NULL,
    outcome      TEXT    NOT NULL CHECK (outcome IN ('exports', 'no_exports', 'listing_failed',
                                                     'unsupported', 'resolve_failed')),
    export_count INTEGER,
    detail       TEXT,
    recorded_at  INTEGER NOT NULL,
    PRIMARY KEY (scan_id, host)
) STRICT, WITHOUT ROWID;

-- One row per (scan, host, export). Discovery and walk columns are written by disjoint upserts,
-- so arrival order does not matter.
CREATE TABLE exports (
    scan_id          INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    host             TEXT    NOT NULL,
    export           TEXT    NOT NULL,
    addr             TEXT,
    nfs_version      TEXT    CHECK (nfs_version IN ('v3', 'v4')),
    source           TEXT    CHECK (source IN ('mount_list', 'v4_pseudo_root', 'explicit')),
    groups           TEXT    CHECK (groups IS NULL OR json_valid(groups)),
    share_flags      TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(share_flags)),
    skip_reason      TEXT    CHECK (skip_reason IS NULL OR json_valid(skip_reason)),
    mount_state      TEXT    CHECK (mount_state IN ('not_attempted', 'mounted', 'denied', 'failed')),
    mount_detail     TEXT,
    root_uid         INTEGER,
    root_gid         INTEGER,
    root_mode        INTEGER,
    harvested        TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(harvested)),
    queued           INTEGER NOT NULL DEFAULT 0 CHECK (queued IN (0, 1)),
    discovered_at    INTEGER,
    walk_status      TEXT    CHECK (walk_status IN ('complete', 'partial', 'covered', 'denied', 'unreachable',
                                                    'host_unavailable', 'failed', 'cancelled',
                                                    'not_walked', 'unknown')),
    walk_detail      TEXT,
    dirs             INTEGER NOT NULL DEFAULT 0,
    files            INTEGER NOT NULL DEFAULT 0,
    dirs_denied      INTEGER NOT NULL DEFAULT 0,
    dirs_failed      INTEGER NOT NULL DEFAULT 0,
    dirs_vanished    INTEGER NOT NULL DEFAULT 0,
    dirs_truncated   INTEGER NOT NULL DEFAULT 0,
    depth_truncated  INTEGER NOT NULL DEFAULT 0,
    skipped_cycle    INTEGER NOT NULL DEFAULT 0,
    skipped_nested   INTEGER NOT NULL DEFAULT 0,
    budget_exhausted INTEGER NOT NULL DEFAULT 0 CHECK (budget_exhausted IN (0, 1)),
    walked_at        INTEGER,
    PRIMARY KEY (scan_id, host, export)
) STRICT, WITHOUT ROWID;
CREATE INDEX exports_host ON exports(host, export);

-- Misconfigurations are not findings. A NULL triage means tested, nothing to report.
CREATE TABLE misconfigs (
    scan_id     INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    host        TEXT    NOT NULL,
    export      TEXT    NOT NULL,
    kind        TEXT    NOT NULL CHECK (kind IN ('no_root_squash', 'insecure_port', 'subtree_escape', 'world_export')),
    status      TEXT    NOT NULL CHECK (status IN ('confirmed', 'indicated', 'not_detected',
                                                   'inconclusive', 'not_applicable')),
    triage      INTEGER CHECK (triage BETWEEN 0 AND 3),
    evidence    TEXT    NOT NULL,
    recorded_at INTEGER NOT NULL,
    PRIMARY KEY (scan_id, host, export, kind)
) STRICT, WITHOUT ROWID;
CREATE INDEX misconfigs_findings ON misconfigs(scan_id, triage) WHERE triage IS NOT NULL;
CREATE INDEX misconfigs_host     ON misconfigs(host, export);

-- matched_pattern holds regex source, so it is not searchable.
CREATE VIRTUAL TABLE findings_fts USING fts5(path, rule, context, content = 'findings', content_rowid = 'id');
CREATE TRIGGER findings_fts_ai AFTER INSERT ON findings BEGIN
    INSERT INTO findings_fts(rowid, path, rule, context) VALUES (new.id, new.path, new.rule, new.context);
END;
CREATE TRIGGER findings_fts_ad AFTER DELETE ON findings BEGIN
    INSERT INTO findings_fts(findings_fts, rowid, path, rule, context)
    VALUES ('delete', old.id, old.path, old.rule, old.context);
END;
CREATE TRIGGER findings_fts_au AFTER UPDATE OF context ON findings
WHEN old.context IS NOT new.context BEGIN
    INSERT INTO findings_fts(findings_fts, rowid, path, rule, context)
    VALUES ('delete', old.id, old.path, old.rule, old.context);
    INSERT INTO findings_fts(rowid, path, rule, context) VALUES (new.id, new.path, new.rule, new.context);
END;
";

pub(crate) struct Migration {
    pub to: i64,
    pub sql: &'static str,
}

pub(crate) const MIGRATIONS: &[Migration] = &[Migration {
    to: 2,
    sql: SCHEMA_V2,
}];

/// Runs every migration above `from` and stamps the identity. The caller owns the transaction.
pub(crate) fn apply_migrations(tx: &rusqlite::Transaction<'_>, from: i64) -> rusqlite::Result<()> {
    for m in MIGRATIONS.iter().filter(|m| m.to > from) {
        tx.execute_batch(m.sql)?;
        tx.pragma_update(None, "user_version", m.to)?;
    }
    tx.pragma_update(None, "application_id", APPLICATION_ID)?;
    Ok(())
}
