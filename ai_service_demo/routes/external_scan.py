"""FastAPI routes for external OSINT discovery, TLS probing, IP resolution, and live inventory."""

from __future__ import annotations

import os
from typing import Any

import jwt
from fastapi import APIRouter, Header, HTTPException, Query
from pydantic import BaseModel, Field

from ..services.external_scan_db import (
    delete_scan_job,
    fetch_global_data,
    fetch_ssl_scan,
    save_external_scan_to_db,
    upsert_ssl_scan,
)
from ..services.osint_service import (
    normalize_domain,
    probe_tls_certificate,
    resolve_host_dns,
    run_external_osint_scan,
)

router = APIRouter(prefix="/api", tags=["external-scan"])


class ExternalScanRequest(BaseModel):
    domain: str = Field(min_length=3, max_length=255)
    organization_name: str | None = None
    repository_url: str | None = None
    industry: str | None = None
    shelf_life_years: int = 12
    business_criticality: str = "critical"
    subdomains: list[str] = Field(default_factory=list)
    scan_configuration: dict[str, Any] = Field(default_factory=dict)
    mode: str = "fast"
    target_id: str | None = None


class PipelineScanRequest(BaseModel):
    domain: str = Field(min_length=3, max_length=255)
    mode: str = "fast"
    target_id: str | None = None


class TestSslRequest(BaseModel):
    host: str = Field(min_length=1, max_length=255)
    port: int = 443
    asset_id: str | None = None


class IpLookupRequest(BaseModel):
    host: str = Field(min_length=1, max_length=255)


def _optional_user_id(authorization: str | None) -> int | None:
    if not authorization or not authorization.lower().startswith("bearer "):
        return None
    token = authorization.split(" ", 1)[1].strip()
    secret = os.getenv("JWT_SECRET_KEY")
    if not token or not secret:
        return None
    try:
        payload = jwt.decode(token, secret, algorithms=["HS256"])
        return int(payload["sub"])
    except Exception:
        return None


@router.post("/external-scan")
def run_external_scan_route(
    request: ExternalScanRequest,
    authorization: str | None = Header(default=None),
):
    """Run public OSINT + Nmap + TLS discovery on a domain and persist to Supabase."""
    try:
        clean_domain = normalize_domain(request.domain)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    user_id = _optional_user_id(authorization)
    scan_result = run_external_osint_scan(
        clean_domain,
        organization_name=request.organization_name,
        shelf_life_years=request.shelf_life_years,
        business_criticality=request.business_criticality.title(),
        extra_subdomains=request.subdomains,
        mode=request.mode,
    )

    saved = save_external_scan_to_db(
        scan_result,
        target_id=request.target_id,
        user_id=user_id,
        repository_url=request.repository_url,
        industry=request.industry,
        shelf_life_years=request.shelf_life_years,
        business_criticality=request.business_criticality.title(),
        scan_configuration=request.scan_configuration,
    )

    return {
        "success": True,
        "targetId": saved["target_id"],
        "target": saved["target"],
        "stats": saved["stats"],
        "summary": scan_result["summary"],
        "domain": clean_domain,
    }


@router.post("/scan_domain_pipeline")
def scan_domain_pipeline_route(request: PipelineScanRequest):
    """Compatible re-scan endpoint for /api/agent/scan returning assets + topology."""
    try:
        clean_domain = normalize_domain(request.domain)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    scan_result = run_external_osint_scan(clean_domain, mode=request.mode)
    if request.target_id:
        save_external_scan_to_db(scan_result, target_id=request.target_id)

    assets_payload = [
        {
            "subdomain": a["host"],
            "ip": a["ip"],
            "ports": a["ports"],
            "algorithm": a["algorithm"],
            "quantum_status": a["quantum_status"],
            "evidence_sources": a["evidence_sources"],
        }
        for a in scan_result["assets"]
    ]
    return {
        "domain": clean_domain,
        "assets": assets_payload,
        "topology": scan_result["topology"],
        "summary": scan_result["summary"],
    }


@router.post("/testssl")
def run_testssl_route(request: TestSslRequest):
    """Run live TLS handshake & X.509 certificate inspection returning testssl-compatible JSON."""
    host = request.host.strip().lower()
    if "://" in host:
        host = host.split("://", 1)[1]
    host = host.split("/")[0].split(":")[0]
    if not host:
        raise HTTPException(status_code=400, detail="Host is required")

    probe = probe_tls_certificate(host, request.port)
    if not probe:
        raise HTTPException(status_code=502, detail=f"Could not complete TLS handshake with {host}:{request.port}")

    if request.asset_id:
        try:
            upsert_ssl_scan(request.asset_id, host, probe["testssl_array"])
        except Exception:
            pass

    return probe["testssl_array"]


@router.get("/ssl-scan/{asset_id}")
def get_ssl_scan_route(asset_id: str):
    """Fetch persisted TLS scan results for a specific asset."""
    rec = fetch_ssl_scan(asset_id)
    if not rec:
        return {"data": None}
    return rec


@router.post("/get_ip")
def get_ip_route(request: IpLookupRequest):
    """Resolve public DNS IP address for a hostname."""
    res = resolve_host_dns(request.host.strip())
    return {"host": res["host"], "ip": res["ip"], "ips": res["ips"]}


@router.get("/global-data")
def get_global_data_route(
    type: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=10, ge=1, le=100),
    targetId: str | None = Query(default=None),
):
    """Return live discovered inventory, ports, services, certs, CBOM, and graph data."""
    return fetch_global_data(data_type=type, page=page, limit=limit, target_id=targetId)


@router.delete("/targets/{target_id}")
def delete_target_route(target_id: str):
    """Delete a scan target and cascade to all discovered assets/findings."""
    deleted = delete_scan_job(target_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Target not found")
    return {"success": True, "deleted": deleted}
