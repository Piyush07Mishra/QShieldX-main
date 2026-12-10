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
