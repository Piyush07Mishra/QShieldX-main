"""PostgreSQL persistence and normalization for QShieldX external OSINT discovery."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import psycopg
from dotenv import load_dotenv
from psycopg.rows import dict_row

from .osint_service import COMMON_PORTS

load_dotenv(Path(__file__).parents[1] / ".env")

BASELINE_DUMMY_SECRETS = [
    {
        "name": "Internal Secret Placeholder (Repo Scan Not Run)",
        "location": "repository/config (requires internal scan)",
        "severity": "Medium",
        "masked_value": "demo_placeholder_••••",
    }
]


def _get_conn() -> psycopg.Connection:
    db_url = os.getenv("DIRECT_URL") or os.getenv("DATABASE_URL")
    if not db_url:
        raise RuntimeError("DIRECT_URL or DATABASE_URL is not configured")
    # Remove prisma-only pgbouncer query flag if falling back to DATABASE_URL
    clean_url = db_url.replace("?pgbouncer=true", "")
    return psycopg.connect(clean_url, connect_timeout=15, row_factory=dict_row)


def save_external_scan_to_db(
    scan_result: dict[str, Any],
    *,
    target_id: str | None = None,
    user_id: int | None = None,
    repository_url: str | None = None,
    industry: str | None = None,
    shelf_life_years: int = 12,
    business_criticality: str = "Critical",
    scan_configuration: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Persist scan_jobs, assets (domains/subdomains/ports/services/certs), findings, graph, ssl_scans, and CBOM."""
    summary = scan_result["summary"]
    domain = scan_result["domain"]
    org_name = scan_result["organization"]

    job_metadata = {
        "duration": f"{scan_result['duration_sec']}s",
        "completed": scan_result["completed_at"],
        "assetCount": summary["assetCount"],
        "domainsCount": summary["assetCount"],
        "assetsDiscovered": summary["assetCount"],
        "certificateCount": summary["certificateCount"],
        "vulnerableAlgorithms": summary["vulnerableAlgorithms"],
        "cbomComponentCount": summary["cbomComponentCount"],
        "expiringCertificates": summary["expiringCertificates"],
        "internetFacingAssets": summary["internetFacingAssets"],
        "quantumReadyPercent": summary["quantumReadyPercent"],
        "riskScore": summary["riskScore"],
        "moscaStatus": summary["moscaStatus"],
        "migrationPriority": summary["migrationPriority"],
        "algorithms": scan_result["algorithms"],
        "quantumRisk": scan_result["quantumRisk"],
    }

    with _get_conn() as conn:
        with conn.cursor() as cur:
            if target_id:
                cur.execute(
                    """
                    UPDATE public.scan_jobs
                    SET target_domain = %s,
                        primary_domain = %s,
                        organization_name = %s,
                        repository_url = COALESCE(%s, repository_url),
                        industry = COALESCE(%s, industry),
                        shelf_life_years = %s,
                        business_criticality = %s,
                        status = 'Completed',
                        mode = 'External Discovery',
                        scan_configuration = COALESCE(%s::jsonb, scan_configuration),
                        metadata = %s::jsonb,
                        updated_at = NOW()
                    WHERE id = %s::uuid
                    RETURNING *;
                    """,
                    (
                        domain,
                        domain,
                        org_name,
                        repository_url,
                        industry,
                        shelf_life_years,
                        business_criticality,
                        json.dumps(scan_configuration) if scan_configuration is not None else None,
                        json.dumps(job_metadata),
                        target_id,
                    ),
                )
                job_row = cur.fetchone()
                if not job_row:
                    target_id = None

            if not target_id:
                cur.execute(
                    """
                    INSERT INTO public.scan_jobs (
                        user_id, target_domain, primary_domain, organization_name,
                        repository_url, industry, shelf_life_years, business_criticality,
                        status, mode, scan_configuration, metadata
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 'Completed', 'External Discovery', %s::jsonb, %s::jsonb)
                    RETURNING *;
                    """,
                    (
                        user_id,
                        domain,
                        domain,
                        org_name,
                        repository_url,
                        industry,
                        shelf_life_years,
                        business_criticality,
                        json.dumps(scan_configuration or {}),
                        json.dumps(job_metadata),
                    ),
                )
                job_row = cur.fetchone()
                target_id = str(job_row["id"])
            else:
                # Clear stale artifacts before inserting fresh scan outputs
                cur.execute("DELETE FROM public.assets WHERE scan_job_id = %s::uuid;", (target_id,))
                cur.execute("DELETE FROM public.findings WHERE scan_job_id = %s::uuid;", (target_id,))
                cur.execute("DELETE FROM public.attack_graph WHERE scan_job_id = %s::uuid;", (target_id,))
                cur.execute("DELETE FROM public.cbom_reports WHERE scan_job_id = %s::uuid;", (target_id,))

            # Insert subdomain/domain assets + linked ssl_scans
            host_asset_ids: dict[str, str] = {}
            for asset in scan_result["assets"]:
                tls_data = asset.get("tls")
                meta = {
                    "host": asset["host"],
                    "name": asset["name"],
                    "subdomain": asset["subdomain"],
                    "ip": asset["ip"],
                    "ips": asset["ips"],
                    "cnames": asset["cnames"],
                    "type": asset["type"],
                    "artifact_type": asset["artifact_type"],
                    "algorithm": asset["algorithm"],
                    "quantum_status": asset["quantum_status"],
                    "riskScore": asset["riskScore"],
                    "status": asset["status"],
                    "ports": asset["ports"],
                    "evidence_sources": asset["evidence_sources"],
                    "cpes": asset["cpes"],
                    "vulns": asset["vulns"],
                    "lastScanned": asset["lastScanned"],
                    "lifetime_years": shelf_life_years,
                    "business_criticality": business_criticality,
                }
                cur.execute(
                    """
                    INSERT INTO public.assets (scan_job_id, asset_type, asset_value, metadata)
                    VALUES (%s::uuid, %s, %s, %s::jsonb)
                    RETURNING id;
                    """,
                    (target_id, asset["asset_type"], asset["host"], json.dumps(meta)),
                )
                asset_id = str(cur.fetchone()["id"])
                host_asset_ids[asset["host"]] = asset_id

                if tls_data and tls_data.get("testssl_array"):
                    cur.execute(
                        """
                        INSERT INTO public.ssl_scans (asset_id, scan_job_id, domain, ssl_data)
                        VALUES (%s::uuid, %s::uuid, %s, %s::jsonb)
                        ON CONFLICT (asset_id) DO UPDATE
                        SET ssl_data = EXCLUDED.ssl_data, scanned_at = NOW();
                        """,
                        (asset_id, target_id, asset["host"], json.dumps(tls_data["testssl_array"])),
                    )

            # Group and insert port & service assets
            port_groups: dict[int, dict[str, Any]] = {}
            service_groups: dict[str, dict[str, Any]] = {}
            for asset in scan_result["assets"]:
                host = asset["host"]
                ip_val = asset["ip"]
                aid = host_asset_ids[host]
                for p in scan_result["ports_by_host"].get(host, []):
                    pnum = int(p["port"])
                    svc_name = p.get("service") or COMMON_PORTS.get(pnum, f"Port-{pnum}")
                    if pnum not in port_groups:
                        severity = 85 if pnum in (21, 23, 80, 3389, 6379, 27017) else 45 if pnum in (443, 8443, 22) else 30
                        port_groups[pnum] = {
                            "port": pnum,
                            "portNumber": pnum,
                            "protocol": p.get("protocol", "TCP"),
                            "service": svc_name,
                            "description": f"{svc_name} protocol on port {pnum}",
                            "severity": severity,
                            "state": "open",
                            "assets": [],
                        }
                    port_groups[pnum]["assets"].append({"id": aid, "name": host, "ip": ip_val})

                    if svc_name not in service_groups:
                        risk = 85 if pnum in (80, 21, 23, 3389) else 55 if pnum in (443, 8443) else 25
                        service_groups[svc_name] = {
                            "name": svc_name,
                            "type": "Network Service",
                            "port": pnum,
                            "protocol": p.get("protocol", "TCP"),
                            "version": "OSINT / Nmap Detected",
                            "riskScore": risk,
                            "trendData": [risk - 5, risk - 2, risk, risk, risk],
                            "lastSeen": "Just now",
                            "assets": [],
                        }
                    service_groups[svc_name]["assets"].append({"id": aid, "name": host, "ip": ip_val})

            for pnum, pmeta in port_groups.items():
                cur.execute(
                    """
                    INSERT INTO public.assets (scan_job_id, asset_type, asset_value, metadata)
                    VALUES (%s::uuid, 'port', %s, %s::jsonb);
                    """,
                    (target_id, str(pnum), json.dumps(pmeta)),
                )

            for sname, smeta in service_groups.items():
                cur.execute(
                    """
                    INSERT INTO public.assets (scan_job_id, asset_type, asset_value, metadata)
                    VALUES (%s::uuid, 'service', %s, %s::jsonb);
                    """,
                    (target_id, sname, json.dumps(smeta)),
                )

            for cert in scan_result["certificates"]:
                cur.execute(
                    """
                    INSERT INTO public.assets (scan_job_id, asset_type, asset_value, metadata)
                    VALUES (%s::uuid, 'certificate', %s, %s::jsonb);
                    """,
                    (target_id, cert["cn"], json.dumps(cert)),
                )

            for f in scan_result["findings"]:
                cur.execute(
                    """
                    INSERT INTO public.findings (
                        scan_job_id, finding_code, title, severity, cvss,
                        description, evidence, remediation, status
                    )
                    VALUES (%s::uuid, %s, %s, %s, %s, %s, %s, %s, %s);
                    """,
                    (
                        target_id,
                        f["finding_code"],
                        f["title"],
                        f["severity"],
                        f["cvss"],
                        f["description"],
                        f["evidence"],
                        f["remediation"],
                        f["status"],
                    ),
                )

            cur.execute(
                """
                INSERT INTO public.attack_graph (scan_job_id, graph_data)
                VALUES (%s::uuid, %s::jsonb);
                """,
                (target_id, json.dumps(scan_result["topology"])),
            )

            exec_summary = (
                f"External OSINT scan of {domain} discovered {summary['assetCount']} public endpoints, "
                f"{len(port_groups)} open port profiles, and {summary['certificateCount']} certificates."
            )
            cur.execute(
                """
                INSERT INTO public.cbom_reports (scan_job_id, domain, executive_summary, report_json)
                VALUES (%s::uuid, %s, %s, %s::jsonb);
                """,
                (target_id, domain, exec_summary, json.dumps(scan_result["cbom"])),
            )

        conn.commit()

    return {
        "target_id": target_id,
        "target": _format_target_row({**job_row, "metadata": job_metadata}),
        "stats": {
            "assets": len(scan_result["assets"]),
            "ports": len(port_groups),
            "services": len(service_groups),
            "certificates": len(scan_result["certificates"]),
            "findings": len(scan_result["findings"]),
            "topologyUpdated": True,
        },
    }


def _format_target_row(row: dict[str, Any]) -> dict[str, Any]:
    meta = row.get("metadata") or {}
    return {
        "id": str(row["id"]),
        "organizationName": row.get("organization_name") or row.get("target_domain"),
        "name": row.get("organization_name") or row.get("target_domain"),
        "target_domain": row.get("target_domain"),
        "primaryDomain": row.get("primary_domain") or row.get("target_domain"),
        "domain": row.get("target_domain"),
        "repositoryUrl": row.get("repository_url") or "N/A",
        "industry": row.get("industry") or "Enterprise",
        "shelf_life_years": row.get("shelf_life_years") or 12,
        "business_criticality": row.get("business_criticality") or "Critical",
        "status": row.get("status") or "Completed",
        "scanMode": row.get("mode") or "External Discovery",
        "lastCompleted": meta.get("completed") or str(row.get("updated_at") or ""),
        "assets": meta.get("assetCount", 0),
        "qars": meta.get("riskScore", 0),
        "quantumStatus": meta.get("moscaStatus") or "Analyzed",
        "metadata": meta,
    }


def _flatten_asset_row(row: dict[str, Any]) -> dict[str, Any]:
    meta = row.get("metadata") or {}
    return {
        **meta,
        "id": str(row["id"]),
        "targetId": str(row["scan_job_id"]),
        "scan_job_id": str(row["scan_job_id"]),
        "asset_type": row["asset_type"],
        "asset_value": row["asset_value"],
        "name": meta.get("name") or row["asset_value"],
        "subdomain": meta.get("subdomain") or row["asset_value"],
        "created_at": str(row.get("created_at") or ""),
    }


def fetch_global_data(
    *,
    data_type: str | None = None,
    page: int = 1,
    limit: int = 10,
    target_id: str | None = None,
) -> dict[str, Any]:
    """Query Supabase discovery tables and format for the QShieldX UI."""
    skip = max(0, (page - 1) * limit)
    has_target_filter = bool(target_id and target_id != "all")

    with _get_conn() as conn:
        with conn.cursor() as cur:
            if data_type in ("assets", "ports", "services"):
                types_filter = (
                    ["port"]
                    if data_type == "ports"
                    else ["service"]
                    if data_type == "services"
                    else ["domain", "subdomain", "ip"]
                )
                where_parts = ["asset_type = ANY(%s)"]
                params: list[Any] = [types_filter]
                if has_target_filter:
                    where_parts.append("scan_job_id = %s::uuid")
                    params.append(target_id)
                where_sql = " AND ".join(where_parts)

                cur.execute(f"SELECT count(*) AS cnt FROM public.assets WHERE {where_sql};", params)
                total = int(cur.fetchone()["cnt"])

                cur.execute(
                    f"""
                    SELECT * FROM public.assets
                    WHERE {where_sql}
                    ORDER BY created_at DESC
                    LIMIT %s OFFSET %s;
                    """,
                    [*params, limit, skip],
                )
                rows = [_flatten_asset_row(r) for r in cur.fetchall()]
                return {
                    "data": rows,
                    "total": total,
                    "page": page,
                    "limit": limit,
                    "totalPages": max(1, (total + limit - 1) // limit),
                }

            # Full summary payload
            if has_target_filter:
                cur.execute("SELECT * FROM public.scan_jobs WHERE id = %s::uuid ORDER BY created_at DESC;", (target_id,))
            else:
                cur.execute("SELECT * FROM public.scan_jobs ORDER BY created_at DESC;")
            job_rows = cur.fetchall()
            targets = [_format_target_row(r) for r in job_rows]

            asset_where = "WHERE scan_job_id = %s::uuid" if has_target_filter else ""
            asset_params = (target_id,) if has_target_filter else ()

            cur.execute(f"SELECT * FROM public.assets {asset_where} ORDER BY created_at DESC;", asset_params)
            all_assets = [_flatten_asset_row(r) for r in cur.fetchall()]

            domain_assets = [a for a in all_assets if a["asset_type"] in ("domain", "subdomain", "ip")]
            ports = [a for a in all_assets if a["asset_type"] == "port"]
            services = [a for a in all_assets if a["asset_type"] == "service"]
            certificates = [a for a in all_assets if a["asset_type"] == "certificate"]

            cur.execute(f"SELECT * FROM public.findings {asset_where} ORDER BY cvss DESC, created_at DESC;", asset_params)
            findings = [
                {
                    "id": r.get("finding_code") or str(r["id"]),
                    "db_id": str(r["id"]),
                    "targetId": str(r["scan_job_id"]),
                    "title": r["title"],
                    "severity": r["severity"],
                    "cvss": float(r["cvss"]),
                    "description": r["description"],
                    "evidence": r["evidence"],
                    "remediation": r["remediation"],
                    "status": r["status"],
                }
                for r in cur.fetchall()
            ]

            cur.execute(f"SELECT * FROM public.attack_graph {asset_where} ORDER BY created_at DESC LIMIT 10;", asset_params)
            topology = [
                {
                    "id": str(r["id"]),
                    "targetId": str(r["scan_job_id"]),
                    **(r["graph_data"] if isinstance(r["graph_data"], dict) else {}),
                }
                for r in cur.fetchall()
            ]

            cur.execute(f"SELECT * FROM public.cbom_reports {asset_where} ORDER BY created_at DESC LIMIT 1;", asset_params)
            cbom_row = cur.fetchone()
            cbom_doc = cbom_row["report_json"] if cbom_row else None

    latest_job = targets[0] if targets else None
    latest_meta = (latest_job or {}).get("metadata") or {}
    algorithms = []
    quantum_risk = []
    for t in targets:
        tmeta = t.get("metadata") or {}
        for alg in tmeta.get("algorithms") or []:
            algorithms.append({**alg, "targetId": t["id"]})
        for qr in tmeta.get("quantumRisk") or []:
            quantum_risk.append({**qr, "targetId": t["id"]})

    scan_summary = (
        {
            "id": latest_job["id"],
            "status": latest_job["status"],
            "organization": latest_job["organizationName"],
            "industry": latest_job["industry"],
            "primaryDomain": latest_job["primaryDomain"],
            "repository": latest_job["repositoryUrl"],
            "discoveryMode": latest_job["scanMode"],
            "shelfLifeYears": latest_job["shelf_life_years"],
            "businessCriticality": latest_job["business_criticality"],
            "duration": latest_meta.get("duration", "0s"),
            "completed": latest_job["lastCompleted"],
            "assetCount": len(domain_assets),
            "riskScore": latest_meta.get("riskScore", 0),
            "quantumReadyPercent": latest_meta.get("quantumReadyPercent", 0),
            "vulnerableAlgorithms": latest_meta.get("vulnerableAlgorithms", 0),
            "criticalSecrets": len(BASELINE_DUMMY_SECRETS),
            "certificateCount": len(certificates),
            "cbomReports": len(targets),
            "cbomComponentCount": latest_meta.get("cbomComponentCount", 0),
            "expiringCertificates": latest_meta.get("expiringCertificates", 0),
            "internetFacingAssets": len(domain_assets),
            "moscaStatus": latest_meta.get("moscaStatus", "Analyzed"),
            "migrationPriority": latest_meta.get("migrationPriority", "Wave 1"),
        }
        if latest_job
        else None
    )

    return {
        "targets": targets,
        "assets": domain_assets,
        "services": services,
        "ports": ports,
        "topology": topology,
        "findings": findings,
        "certificates": certificates,
        "algorithms": algorithms,
        "secrets": BASELINE_DUMMY_SECRETS if targets else [],
        "quantumRisk": quantum_risk,
        "cbom": cbom_doc,
        "scan": scan_summary,
    }


def delete_scan_job(target_id: str) -> int:
    with _get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM public.scan_jobs WHERE id = %s::uuid RETURNING id;", (target_id,))
            deleted = cur.fetchall()
        conn.commit()
    return len(deleted)


def fetch_ssl_scan(asset_id: str) -> dict[str, Any] | None:
    with _get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT ssl_data, scanned_at FROM public.ssl_scans WHERE asset_id = %s::uuid;", (asset_id,))
            row = cur.fetchone()
    if not row:
        return None
    return {"data": row["ssl_data"], "scannedAt": row["scanned_at"].isoformat() if row["scanned_at"] else None}


def upsert_ssl_scan(asset_id: str, domain: str, ssl_array: list[dict[str, Any]]) -> None:
    with _get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT scan_job_id FROM public.assets WHERE id = %s::uuid;", (asset_id,))
            arow = cur.fetchone()
            scan_job_id = str(arow["scan_job_id"]) if arow else None
            cur.execute(
                """
                INSERT INTO public.ssl_scans (asset_id, scan_job_id, domain, ssl_data)
                VALUES (%s::uuid, %s::uuid, %s, %s::jsonb)
                ON CONFLICT (asset_id) DO UPDATE
                SET ssl_data = EXCLUDED.ssl_data, domain = EXCLUDED.domain, scanned_at = NOW();
                """,
                (asset_id, scan_job_id, domain, json.dumps(ssl_array)),
            )
        conn.commit()
