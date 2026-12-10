import { NextResponse } from "next/server";

export const maxDuration = 300;
export const dynamic = "force-dynamic";

const BACKEND_URL = process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8000";

export async function POST(request: Request) {
  try {
    const payload = await request.json();
    const targetId = payload.targetId;
    const scanMode = payload.mode || "fast";

    if (!targetId) {
      return NextResponse.json({ error: "Target ID required" }, { status: 400 });
    }

    // Look up target domain from live backend inventory
    let targetDomain = payload.domain;
    let orgName: string | undefined;
    if (!targetDomain) {
      const infoResp = await fetch(
        `${BACKEND_URL}/api/global-data?targetId=${encodeURIComponent(targetId)}`,
        { cache: "no-store" }
      );
      if (infoResp.ok) {
        const info = await infoResp.json();
        const t = info?.targets?.[0];
        targetDomain = t?.target_domain || t?.primaryDomain || t?.domain;
        orgName = t?.organizationName || t?.name;
      }
    }

    if (!targetDomain) {
      return NextResponse.json({ error: "Target domain not found" }, { status: 404 });
    }

    const resp = await fetch(`${BACKEND_URL}/api/external-scan`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        domain: targetDomain,
        organization_name: orgName,
        mode: scanMode,
        target_id: targetId,
      }),
    });

    const data = await resp.json();
    if (!resp.ok) {
      return NextResponse.json(
        { error: "Failed to process pipeline scan", detail: data?.detail || "Backend scan failed" },
        { status: resp.status }
      );
    }

    return NextResponse.json(
      {
        success: true,
        message: `Pipeline scan complete: ${data.stats?.assets ?? 0} assets, ${data.stats?.ports ?? 0} ports discovered.`,
        stats: data.stats || {},
        target: data.target,
      },
      { status: 200 }
    );
  } catch (error: any) {
    console.error("Agent pipeline execution failed:", error);
    return NextResponse.json(
      { error: "Failed to process pipeline scan", detail: error?.message || String(error) },
      { status: 500 }
    );
  }
}
