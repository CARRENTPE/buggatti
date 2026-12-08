-- Scam Evidence Logger: Hostinger MySQL / MariaDB schema
-- Run once in Hostinger phpMyAdmin (SQL tab) on database u303154098_link. Safe to re-run.

create table if not exists visits (
    id               bigint auto_increment primary key,
    visit_token      char(36)    not null unique,
    created_at       datetime(6) not null default current_timestamp(6),
    ip_address       varchar(45) not null,
    user_agent       text,
    browser          varchar(64),
    browser_version  varchar(32),
    os               varchar(64),
    device           varchar(16) not null default 'unknown',
    language         varchar(64),
    screen_width     int         check (screen_width  between 1 and 20000),
    screen_height    int         check (screen_height between 1 and 20000),
    referrer         text,
    consent_status   varchar(16) not null default 'pending'
                     check (consent_status in ('pending', 'granted', 'declined')),
    consent_at       datetime(6) null,
    index visits_created_at_idx (created_at),
    index visits_ip_idx         (ip_address)
) engine=InnoDB default charset=utf8mb4 collate=utf8mb4_unicode_ci;

-- Fixed-window rate-limit counters, shared by every serverless instance.
create table if not exists rate_limits (
    bucket        varchar(128) not null,
    window_start  datetime     not null,
    hits          int          not null default 1,
    primary key (bucket, window_start)
) engine=InnoDB default charset=utf8mb4 collate=utf8mb4_unicode_ci;
