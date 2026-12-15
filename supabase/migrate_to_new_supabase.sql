-- ============================================================================
-- QShieldX Full Migration & Data Export Bundle (Old -> New Supabase Account)
-- Generated from live database: niezckmypzqzqmdwpqxo
-- Includes:
--   1. Core Schema (qshieldx_user, project, repository, cbom)
--   2. Storage Buckets & RLS Policies (attack-graphs, cbom, raw-scans, reports)
--   3. Extracted Seed Data & Sequence Resets (14 users, 3 projects, 1 repo)
-- ============================================================================

-- ============================================
-- USERS
-- ============================================

CREATE TABLE IF NOT EXISTS qshieldx_user (
    user_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_name VARCHAR(100) NOT NULL,
    email VARCHAR(255) NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role VARCHAR(20) NOT NULL DEFAULT 'visitor',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT user_role_check
        CHECK (role IN ('admin', 'dev', 'visitor'))
);

CREATE INDEX IF NOT EXISTS idx_qshieldx_user_email
    ON qshieldx_user(email);


-- ============================================
-- PROJECTS
-- ============================================

CREATE TABLE IF NOT EXISTS project (
    project_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_name VARCHAR(255) NOT NULL,

    user_id BIGINT NOT NULL,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_project_user
        FOREIGN KEY (user_id)
        REFERENCES qshieldx_user(user_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_project_user_id
    ON project(user_id);


-- ============================================
-- REPOSITORIES
-- ============================================

CREATE TABLE IF NOT EXISTS repository (
    repository_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    project_id BIGINT NOT NULL,

    repo_uri TEXT NOT NULL,
    repo_name VARCHAR(255),
    repo_branch VARCHAR(255) DEFAULT 'main',

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_repository_project
        FOREIGN KEY (project_id)
        REFERENCES project(project_id)
        ON DELETE CASCADE,

    CONSTRAINT unique_project_repository
        UNIQUE (project_id, repo_uri)
);

CREATE INDEX IF NOT EXISTS idx_repository_project_id
    ON repository(project_id);


-- ============================================
-- CBOM
-- ============================================

CREATE TABLE IF NOT EXISTS cbom (
    cbom_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    repository_id BIGINT NOT NULL,

    tool VARCHAR(50) NOT NULL,
    data JSONB NOT NULL,

    commit_hash VARCHAR(100),
    branch VARCHAR(255),

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_cbom_repository
        FOREIGN KEY (repository_id)
        REFERENCES repository(repository_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_cbom_repository_id
    ON cbom(repository_id);

CREATE INDEX IF NOT EXISTS idx_cbom_commit_hash
    ON cbom(commit_hash);

CREATE INDEX IF NOT EXISTS idx_cbom_tool
    ON cbom(tool);

-- ============================================
-- STORAGE BUCKETS & RLS POLICIES
-- Extracted from active QShieldX Supabase DB
-- ============================================

INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
VALUES
    ('attack-graphs', 'attack-graphs', FALSE, NULL, NULL),
    ('cbom', 'cbom', FALSE, NULL, NULL),
    ('raw-scans', 'raw-scans', FALSE, NULL, NULL),
    ('reports', 'reports', FALSE, NULL, NULL)
ON CONFLICT (id) DO NOTHING;

DO $$
DECLARE
    bucket_name TEXT;
    buckets TEXT[] := ARRAY['attack-graphs', 'cbom', 'raw-scans', 'reports'];
BEGIN
    FOREACH bucket_name IN ARRAY buckets LOOP
        IF NOT EXISTS (
            SELECT 1 FROM pg_policies
            WHERE schemaname = 'storage'
              AND tablename = 'objects'
              AND policyname = format('Users can insert their own %s', bucket_name)
        ) THEN
            EXECUTE format(
                'CREATE POLICY %I ON storage.objects FOR INSERT TO authenticated WITH CHECK (bucket_id = %L AND (select auth.uid()) = owner);',
                format('Users can insert their own %s', bucket_name),
                bucket_name
            );
        END IF;

        IF NOT EXISTS (
            SELECT 1 FROM pg_policies
            WHERE schemaname = 'storage'
              AND tablename = 'objects'
              AND policyname = format('Users can view their own %s', bucket_name)
        ) THEN
            EXECUTE format(
                'CREATE POLICY %I ON storage.objects FOR SELECT TO authenticated USING (bucket_id = %L AND (select auth.uid()) = owner);',
                format('Users can view their own %s', bucket_name),
                bucket_name
            );
        END IF;
    END LOOP;
END $$;


-- ============================================
-- QShieldX Seed Data Extracted from Old Supabase DB
-- Source Project: niezckmypzqzqmdwpqxo
-- ============================================

BEGIN;

-- Storage Buckets
INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types) VALUES ('attack-graphs', 'attack-graphs', FALSE, NULL, NULL) ON CONFLICT (id) DO NOTHING;
INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types) VALUES ('cbom', 'cbom', FALSE, NULL, NULL) ON CONFLICT (id) DO NOTHING;
INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types) VALUES ('raw-scans', 'raw-scans', FALSE, NULL, NULL) ON CONFLICT (id) DO NOTHING;
INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types) VALUES ('reports', 'reports', FALSE, NULL, NULL) ON CONFLICT (id) DO NOTHING;

-- Table: public.qshieldx_user (14 rows)
INSERT INTO "public"."qshieldx_user" ("user_id", "user_name", "email", "password_hash", "role", "created_at") OVERRIDING SYSTEM VALUE VALUES (1, 'parthakadam', 'parthakadam@gmail.com', '$argon2id$v=19$m=65536,t=3,p=4$AJxjr7YHvQYUDHFOwnn3vA$Dg6nFBxg+4iIDv/uS8mkRTOePCaSwneNvGvJgfLpEfg', 'visitor', '2026-09-19 17:43:06.611000+00:00') ON CONFLICT DO NOTHING;
INSERT INTO "public"."qshieldx_user" ("user_id", "user_name", "email", "password_hash", "role", "created_at") OVERRIDING SYSTEM VALUE VALUES (2, 'partha', 'abcd', '$argon2id$v=19$m=65536,t=3,p=4$qiYMYp0nq6Xjo6/HHBHHKg$/jdPJOHR1XQkSZPCaPl44ModfyWkUqInK5HSCwipTBg', 'visitor', '2026-09-19 18:04:49.876000+00:00') ON CONFLICT DO NOTHING;
INSERT INTO "public"."qshieldx_user" ("user_id", "user_name", "email", "password_hash", "role", "created_at") OVERRIDING SYSTEM VALUE VALUES (3, 'Prashik Sasane', 'prashik.sasane24@vit.edu', '$argon2id$v=19$m=65536,t=3,p=4$eEqLiVgqiUclAC7hRrFJzA$s52Jj3id2+sTfq6NjVvpBsMENPLoc9M8xCCuYFpMzt4', 'visitor', '2026-09-22 04:57:41.034000+00:00') ON CONFLICT DO NOTHING;
INSERT INTO "public"."qshieldx_user" ("user_id", "user_name", "email", "password_hash", "role", "created_at") OVERRIDING SYSTEM VALUE VALUES (4, 'Prashik Sasane', 'prashik.sasane85@vit.edu', '$argon2id$v=19$m=65536,t=3,p=4$ylB8Sob7W/J2Nf61UHvFFA$iffsh6uIeEyQpdMrVXUh4fXkPOFfpK6XGyTc9qCQABI', 'visitor', '2026-09-22 04:59:14.772000+00:00') ON CONFLICT DO NOTHING;
INSERT INTO "public"."qshieldx_user" ("user_id", "user_name", "email", "password_hash", "role", "created_at") OVERRIDING SYSTEM VALUE VALUES (5, 'prashikSasane', 'prashiksasane09@gmail.com', '$argon2id$v=19$m=65536,t=3,p=4$Jv93qD7hFXWCdImCl6feGw$L+SUCLYDM0hZG7ZZN+ItmmwDkYuUZUXhfjjt0sYQFMw', 'visitor', '2026-09-22 05:05:17.568000+00:00') ON CONFLICT DO NOTHING;
INSERT INTO "public"."qshieldx_user" ("user_id", "user_name", "email", "password_hash", "role", "created_at") OVERRIDING SYSTEM VALUE VALUES (6, 'prashikSasane', 'prashiksasane009@gmail.com', '$argon2id$v=19$m=65536,t=3,p=4$uDPmpBO08SnuXmMlClWDgQ$jOBrvRIqlz+0YYa2IiNLQ5AhAnvEF0Q0iypg5pdhqHE', 'visitor', '2026-09-22 05:06:28.138000+00:00') ON CONFLICT DO NOTHING;
INSERT INTO "public"."qshieldx_user" ("user_id", "user_name", "email", "password_hash", "role", "created_at") OVERRIDING SYSTEM VALUE VALUES (8, 'Prashik Sasane', 'prashiksasane0009@gmail.com', '$argon2id$v=19$m=65536,t=3,p=4$7CtAMsAHAYtegwyi/72QWw$waaI0R46pc4vIn6TDNgUu5+WSwPDSFqVSs804wGPtxo', 'visitor', '2026-09-22 05:16:24.599000+00:00') ON CONFLICT DO NOTHING;
INSERT INTO "public"."qshieldx_user" ("user_id", "user_name", "email", "password_hash", "role", "created_at") OVERRIDING SYSTEM VALUE VALUES (9, 'Prashik Sasane', 'prashik.sasane009@gmail.com', '$argon2id$v=19$m=65536,t=3,p=4$d6nezfed9v94cNKomfID2A$CmMlyIJ18OafgEw8J3i9aAcfr0RHw8OUv51hCV8hbdM', 'visitor', '2026-09-22 05:30:40.222000+00:00') ON CONFLICT DO NOTHING;
INSERT INTO "public"."qshieldx_user" ("user_id", "user_name", "email", "password_hash", "role", "created_at") OVERRIDING SYSTEM VALUE VALUES (10, 'partha', 'partha', '$argon2id$v=19$m=65536,t=3,p=4$/XwWUMPh5rp9gIp1BrO7rw$HM9+ttUaX+s9C0Pcf4E+KqrfqI7yUfkZQzBPhnsuvfs', 'visitor', '2026-09-22 08:34:04.193000+00:00') ON CONFLICT DO NOTHING;
INSERT INTO "public"."qshieldx_user" ("user_id", "user_name", "email", "password_hash", "role", "created_at") OVERRIDING SYSTEM VALUE VALUES (11, 'Todower', 'par@gmali.cmo', '$argon2id$v=19$m=65536,t=3,p=4$lxg3JXsY/O56VnSxvDHRhQ$B3ueUxW+tEO3Jw8KchNX9DDGL9CrCWs/WRRZCBmPO20', 'visitor', '2026-09-22 10:19:16.764000+00:00') ON CONFLICT DO NOTHING;
INSERT INTO "public"."qshieldx_user" ("user_id", "user_name", "email", "password_hash", "role", "created_at") OVERRIDING SYSTEM VALUE VALUES (12, 'dsds', 'arya@example.com', '$argon2id$v=19$m=65536,t=3,p=4$LtVJ4BnC9rUagHOdRk8+lA$Fd7jLVD3phxU4ve0zAIpYCw+w2h4dWDf6S3pKcVkff4', 'visitor', '2026-09-24 13:43:09.681000+00:00') ON CONFLICT DO NOTHING;
INSERT INTO "public"."qshieldx_user" ("user_id", "user_name", "email", "password_hash", "role", "created_at") OVERRIDING SYSTEM VALUE VALUES (13, 'admin4', 'admin4@gmail.com', '$argon2id$v=19$m=65536,t=3,p=4$cjWsiv1GOGghgGEJ37irSQ$s3V/rGGE0U44YhWDCNDhWueHVXUs83ory0c7eNYdrq4', 'visitor', '2026-09-26 07:26:42.472000+00:00') ON CONFLICT DO NOTHING;
INSERT INTO "public"."qshieldx_user" ("user_id", "user_name", "email", "password_hash", "role", "created_at") OVERRIDING SYSTEM VALUE VALUES (14, 'admin19', 'admin19@gmail.com', '$argon2id$v=19$m=65536,t=3,p=4$uquZ9Rcau6WDXz0eBo8JOw$Yx9YgbVp2PjlnsXyoS3wMm451GdlBqQi/KrCdf+6fh8', 'visitor', '2026-09-26 11:37:11.813000+00:00') ON CONFLICT DO NOTHING;
INSERT INTO "public"."qshieldx_user" ("user_id", "user_name", "email", "password_hash", "role", "created_at") OVERRIDING SYSTEM VALUE VALUES (15, 'Prashik Sasane', 'prashiksasane7009@gmail.com', '$argon2id$v=19$m=65536,t=3,p=4$STPwtPdjaxANmZdQNkXNOg$Bjd+xq1lvE3zX9MP8NmIdfdgfzJDUem+GBlsyMcKssc', 'visitor', '2026-09-26 13:23:13.545000+00:00') ON CONFLICT DO NOTHING;
SELECT setval(pg_get_serial_sequence('public.qshieldx_user', 'user_id'), COALESCE((SELECT MAX("user_id") FROM "public"."qshieldx_user"), 1), true);

-- Table: public.project (3 rows)
INSERT INTO "public"."project" ("project_id", "project_name", "user_id", "created_at", "updated_at") OVERRIDING SYSTEM VALUE VALUES (1, 'my-projectverygood', 2, '2026-09-19 18:06:00.784000+00:00', '2026-09-19 18:06:00.784000+00:00') ON CONFLICT DO NOTHING;
INSERT INTO "public"."project" ("project_id", "project_name", "user_id", "created_at", "updated_at") OVERRIDING SYSTEM VALUE VALUES (2, 'bestprojectintheworld', 2, '2026-09-19 18:17:40.980000+00:00', '2026-09-19 18:17:40.980000+00:00') ON CONFLICT DO NOTHING;
INSERT INTO "public"."project" ("project_id", "project_name", "user_id", "created_at", "updated_at") OVERRIDING SYSTEM VALUE VALUES (3, 'dsds', 10, '2026-09-22 08:34:56.811000+00:00', '2026-09-22 08:34:56.811000+00:00') ON CONFLICT DO NOTHING;
SELECT setval(pg_get_serial_sequence('public.project', 'project_id'), COALESCE((SELECT MAX("project_id") FROM "public"."project"), 1), true);

-- Table: public.repository (1 rows)
INSERT INTO "public"."repository" ("repository_id", "project_id", "repo_uri", "repo_name", "repo_branch", "created_at", "updated_at") OVERRIDING SYSTEM VALUE VALUES (1, 3, 'this is repo', 'string', 'string', '2026-09-22 08:43:16.938000+00:00', '2026-09-22 08:43:16.938000+00:00') ON CONFLICT DO NOTHING;
SELECT setval(pg_get_serial_sequence('public.repository', 'repository_id'), COALESCE((SELECT MAX("repository_id") FROM "public"."repository"), 1), true);

-- Table: public.cbom (0 rows)

COMMIT;
