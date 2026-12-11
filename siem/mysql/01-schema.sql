-- SIEM schema. Runs once, on first start of an empty MySQL data volume.
-- All DATETIME columns hold UTC (the app sets time_zone = '+00:00').

USE siem;

CREATE TABLE webhooks (
    id              INT UNSIGNED    NOT NULL AUTO_INCREMENT PRIMARY KEY,
    name            VARCHAR(128)    NOT NULL,
    slug            VARCHAR(64)     NOT NULL,
    description     TEXT            NOT NULL,
    timestamp_field VARCHAR(255)    NULL,              -- dotted path to the event time; NULL = common keys
    summary_template VARCHAR(512)   NULL,              -- e.g. "{user} {action} from {src_ip}"; NULL = message/JSON
    token_hash      CHAR(64)        NOT NULL,          -- sha256 hex of the bearer token
    token_hint      VARCHAR(8)      NOT NULL,          -- last 4 chars, for identification
    enabled         TINYINT(1)      NOT NULL DEFAULT 1,
    created_at      DATETIME(6)     NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    event_count     BIGINT UNSIGNED NOT NULL DEFAULT 0,
    last_event_at   DATETIME(6)     NULL,
    UNIQUE KEY ux_webhooks_slug (slug)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE logs (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
    webhook_id      INT UNSIGNED    NOT NULL,
    ts              DATETIME(6)     NOT NULL,          -- event time from the payload, else received_at
    received_at     DATETIME(6)     NOT NULL,
    source_ip       VARCHAR(45)     NOT NULL,
    payload         JSON            NOT NULL,
    KEY ix_logs_ts (ts),
    KEY ix_logs_webhook_ts (webhook_id, ts),
    KEY ix_logs_received (received_at),
    CONSTRAINT fk_logs_webhook FOREIGN KEY (webhook_id) REFERENCES webhooks (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE alert_rules (
    id                      INT UNSIGNED  NOT NULL AUTO_INCREMENT PRIMARY KEY,
    name                    VARCHAR(128)  NOT NULL,
    description             TEXT          NOT NULL,
    criticality             ENUM('informational','low','medium','high','critical') NOT NULL,
    mitre_tactics           JSON          NOT NULL,    -- ["TA0011", ...]
    mitre_techniques        JSON          NOT NULL,    -- ["T1071.004", ...]
    recommended_action      TEXT          NOT NULL,
    regex                   TEXT          NULL,
    regex_field             VARCHAR(255)  NULL,        -- dotted path; NULL = whole event
    sql_query               TEXT          NULL,
    webhook_id              INT UNSIGNED  NULL,        -- NULL = all webhooks
    interval_seconds        INT UNSIGNED  NOT NULL DEFAULT 300,
    threshold               INT UNSIGNED  NOT NULL DEFAULT 1,
    email_enabled           TINYINT(1)    NOT NULL DEFAULT 1,
    email_cooldown_seconds  INT UNSIGNED  NOT NULL DEFAULT 300,
    enabled                 TINYINT(1)    NOT NULL DEFAULT 1,
    last_run_at             DATETIME(6)   NULL,
    last_error              TEXT          NULL,
    last_emailed_at         DATETIME(6)   NULL,
    created_at              DATETIME(6)   NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at              DATETIME(6)   NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    CONSTRAINT fk_rules_webhook FOREIGN KEY (webhook_id) REFERENCES webhooks (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE alerts (
    id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
    rule_id             INT UNSIGNED    NULL,
    rule_name           VARCHAR(128)    NOT NULL,      -- snapshot, survives rule edits/deletes
    criticality         ENUM('informational','low','medium','high','critical') NOT NULL,
    mitre_tactics       JSON            NOT NULL,
    mitre_techniques    JSON            NOT NULL,
    triggered_at        DATETIME(6)     NOT NULL,
    trigger_type        ENUM('regex','sql') NOT NULL,
    webhook_id          INT UNSIGNED    NULL,
    log_id              BIGINT UNSIGNED NULL,
    match_count         INT UNSIGNED    NOT NULL DEFAULT 1,
    summary             TEXT            NOT NULL,
    sample              JSON            NULL,
    email_status        ENUM('pending','sent','failed','suppressed','disabled') NOT NULL,
    email_detail        TEXT            NULL,
    acknowledged        TINYINT(1)      NOT NULL DEFAULT 0,
    acknowledged_at     DATETIME(6)     NULL,
    KEY ix_alerts_triggered (triggered_at),
    KEY ix_alerts_rule (rule_id),
    CONSTRAINT fk_alerts_rule FOREIGN KEY (rule_id) REFERENCES alert_rules (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
