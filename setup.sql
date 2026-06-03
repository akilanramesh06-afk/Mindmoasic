-- ══════════════════════════════════════════════════════════════
--  MindMosaic – MySQL Database Setup Script
--  Run: mysql -u root -p < setup.sql
-- ══════════════════════════════════════════════════════════════

CREATE DATABASE IF NOT EXISTS mindmosaic
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE mindmosaic;

-- ── Users ─────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS users (
  id            INT          NOT NULL AUTO_INCREMENT,
  email         VARCHAR(255) NOT NULL,
  name          VARCHAR(120) NOT NULL,
  password_hash VARCHAR(255) NOT NULL,
  avatar_url    VARCHAR(500) DEFAULT NULL,
  bio           TEXT         DEFAULT NULL,
  created_at    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  UNIQUE KEY uq_users_email (email)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ── Therapy Sessions ──────────────────────────────────────────
CREATE TABLE IF NOT EXISTS therapy_sessions (
  id           INT      NOT NULL AUTO_INCREMENT,
  user_id      INT      NOT NULL,
  started_at   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  completed_at DATETIME DEFAULT NULL,
  goal         VARCHAR(500) DEFAULT NULL,
  micro_plan   TEXT     DEFAULT NULL,
  PRIMARY KEY (id),
  KEY idx_therapy_sessions_user (user_id),
  CONSTRAINT fk_ts_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ── Mood Fragments ────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS mood_fragments (
  id                   INT          NOT NULL AUTO_INCREMENT,
  session_id           INT          NOT NULL,
  emotion              VARCHAR(80)  NOT NULL,
  confidence           FLOAT        NOT NULL,
  evidence             VARCHAR(500) NOT NULL,
  suggested_micro_step VARCHAR(500) DEFAULT NULL,
  PRIMARY KEY (id),
  KEY idx_mood_fragments_session (session_id),
  CONSTRAINT fk_mf_session FOREIGN KEY (session_id) REFERENCES therapy_sessions(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ── Journal Entries ───────────────────────────────────────────
CREATE TABLE IF NOT EXISTS journal_entries (
  id         INT      NOT NULL AUTO_INCREMENT,
  user_id    INT      NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  text       TEXT     NOT NULL,
  mood       TINYINT  DEFAULT NULL COMMENT '1–10 numeric mood score',
  tags       VARCHAR(300) DEFAULT NULL COMMENT 'Comma-separated tags',
  sentiment  VARCHAR(80)  DEFAULT NULL,
  is_private TINYINT(1) NOT NULL DEFAULT 1,
  PRIMARY KEY (id),
  KEY idx_journal_entries_user    (user_id),
  KEY idx_journal_entries_created (created_at),
  CONSTRAINT fk_je_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ── Password Reset Tokens ─────────────────────────────────────
CREATE TABLE IF NOT EXISTS password_reset_tokens (
  id         INT          NOT NULL AUTO_INCREMENT,
  user_id    INT          NOT NULL,
  token      VARCHAR(255) NOT NULL,
  expires_at DATETIME     NOT NULL,
  used       TINYINT(1)   NOT NULL DEFAULT 0,
  created_at DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  UNIQUE KEY uq_prt_token (token),
  KEY idx_prt_user (user_id),
  CONSTRAINT fk_prt_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ── Demo seed user (password: password123) ────────────────────
INSERT IGNORE INTO users (email, name, password_hash)
VALUES (
  'demo@mindmosaic.app',
  'Demo Student',
  '$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewdBPj/RK.s5uFGm'
);

-- ── Helpful views ─────────────────────────────────────────────
CREATE OR REPLACE VIEW v_weekly_mood AS
SELECT
  user_id,
  DATE(created_at)            AS entry_date,
  AVG(mood)                   AS avg_mood,
  COUNT(*)                    AS entry_count,
  GROUP_CONCAT(sentiment)     AS sentiments
FROM journal_entries
WHERE created_at >= DATE_SUB(NOW(), INTERVAL 7 DAY)
  AND mood IS NOT NULL
GROUP BY user_id, DATE(created_at);

CREATE OR REPLACE VIEW v_emotion_summary AS
SELECT
  user_id,
  sentiment                   AS emotion,
  COUNT(*)                    AS total,
  MAX(created_at)             AS last_seen
FROM journal_entries
WHERE sentiment IS NOT NULL
GROUP BY user_id, sentiment;
