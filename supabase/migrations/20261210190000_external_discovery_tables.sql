-- ============================================================================
-- QShieldX External OSINT Discovery & CBOM Tables
-- Supports Discovery Wizard -> OSINT/Nmap/TLS -> UI Inventory & Graph Views
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1. Scan Jobs (Discovery Targets)
CREATE TABLE IF NOT EXISTS public.scan_jobs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id BIGINT REFERENCES public.qshieldx_user(user_id) ON DELETE SET NULL,
    target_domain TEXT NOT NULL,
    primary_domain TEXT,
    organization_name TEXT NOT NULL,
    repository_url TEXT,
    industry TEXT,
    shelf_life_years INTEGER NOT NULL DEFAULT 12,
    business_criticality TEXT NOT NULL DEFAULT 'Critical',
    status TEXT NOT NULL DEFAULT 'Completed',
    mode TEXT NOT NULL DEFAULT 'External Discovery',
    scan_configuration JSONB NOT NULL DEFAULT '{}'::jsonb,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_scan_jobs_user_id ON public.scan_jobs(user_id);
CREATE INDEX IF NOT EXISTS idx_scan_jobs_domain ON public.scan_jobs(target_domain);
CREATE INDEX IF NOT EXISTS idx_scan_jobs_created_at ON public.scan_jobs(created_at DESC);

-- 2. Discovered Assets (Domains, Subdomains, IPs, Ports, Services, Certificates)
CREATE TABLE IF NOT EXISTS public.assets (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_job_id UUID NOT NULL REFERENCES public.scan_jobs(id) ON DELETE CASCADE,
    asset_type TEXT NOT NULL,
    asset_value TEXT NOT NULL,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_assets_scan_job_id ON public.assets(scan_job_id);
CREATE INDEX IF NOT EXISTS idx_assets_type ON public.assets(asset_type);
CREATE INDEX IF NOT EXISTS idx_assets_created_at ON public.assets(created_at DESC);

-- 3. Cryptographic & Network Findings
CREATE TABLE IF NOT EXISTS public.findings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_job_id UUID NOT NULL REFERENCES public.scan_jobs(id) ON DELETE CASCADE,
    finding_code TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    cvss NUMERIC(4,1) NOT NULL DEFAULT 5.0,
    description TEXT,
    evidence TEXT,
    remediation TEXT,
    status TEXT NOT NULL DEFAULT 'Open',
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_findings_scan_job_id ON public.findings(scan_job_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON public.findings(severity);

-- 4. Attack / Topology Graph
CREATE TABLE IF NOT EXISTS public.attack_graph (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_job_id UUID NOT NULL REFERENCES public.scan_jobs(id) ON DELETE CASCADE,
    graph_data JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_attack_graph_scan_job_id ON public.attack_graph(scan_job_id);

-- 5. Detailed TLS / SSL Probe Results (testssl-compatible payload)
CREATE TABLE IF NOT EXISTS public.ssl_scans (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    asset_id UUID UNIQUE REFERENCES public.assets(id) ON DELETE CASCADE,
    scan_job_id UUID REFERENCES public.scan_jobs(id) ON DELETE CASCADE,
    domain TEXT NOT NULL,
    ssl_data JSONB NOT NULL,
    scanned_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_ssl_scans_scan_job_id ON public.ssl_scans(scan_job_id);
CREATE INDEX IF NOT EXISTS idx_ssl_scans_domain ON public.ssl_scans(domain);

-- 6. CycloneDX 1.7 CBOM Reports
CREATE TABLE IF NOT EXISTS public.cbom_reports (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_job_id UUID NOT NULL REFERENCES public.scan_jobs(id) ON DELETE CASCADE,
    domain TEXT NOT NULL,
    executive_summary TEXT,
    report_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_cbom_reports_scan_job_id ON public.cbom_reports(scan_job_id);

-- Enable Row-Level Security (backend connects via privileged postgres role; blocks unauthenticated anon writes)
ALTER TABLE public.scan_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.assets ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.attack_graph ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ssl_scans ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.cbom_reports ENABLE ROW LEVEL SECURITY;
