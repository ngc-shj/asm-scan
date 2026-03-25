-- ASM Scan Asset Database Schema

CREATE TABLE IF NOT EXISTS scans (
  id          TEXT PRIMARY KEY,       -- UUIDv4
  target      TEXT NOT NULL,
  mode        TEXT NOT NULL,          -- passive | active
  started_at  TEXT NOT NULL,
  finished_at TEXT,
  status      TEXT DEFAULT 'running'  -- running | done | error
);

CREATE TABLE IF NOT EXISTS assets (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  target      TEXT NOT NULL,           -- parent domain or scope name
  type        TEXT NOT NULL,           -- subdomain | ip | service | cert | email_security | dns_security
  value       TEXT NOT NULL,           -- actual value (e.g. api.example.com)
  metadata    TEXT,                    -- JSON string (additional info)
  status      TEXT DEFAULT 'active',   -- active | gone
  change_type TEXT,                    -- new | changed | gone | unchanged
  first_seen  TEXT NOT NULL,
  last_seen   TEXT NOT NULL,
  scan_id     TEXT NOT NULL,
  FOREIGN KEY (scan_id) REFERENCES scans(id),
  UNIQUE(target, type, value, scan_id)
);

CREATE INDEX IF NOT EXISTS idx_assets_target ON assets(target);
CREATE INDEX IF NOT EXISTS idx_assets_type ON assets(type);
CREATE INDEX IF NOT EXISTS idx_assets_value ON assets(value);
CREATE INDEX IF NOT EXISTS idx_assets_scan_id ON assets(scan_id);
