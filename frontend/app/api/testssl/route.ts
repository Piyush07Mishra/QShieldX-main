import { NextResponse } from "next/server";

export const maxDuration = 300;
const BACKEND_URL = process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8000";

export async function GET(request: Request) {
  try {
    const { searchParams } = new URL(request.url);
    const assetId = searchParams.get("assetId");
    if (!assetId) {
      return NextResponse.json({ error: "assetId is required" }, { status: 400 });
    }
    const resp = await fetch(`${BACKEND_URL}/api/ssl-scan/${assetId}`, {
      cache: "no-store",
    });
    const data = await resp.json();
    return NextResponse.json(data, { status: resp.status });
  } catch (error) {
    console.error("SSL fetch error:", error);
    return NextResponse.json({ error: "Failed to fetch SSL data" }, { status: 500 });
  }
}

export async function POST(request: Request) {
  try {
    const { domain, assetId } = await request.json();
    if (!domain) {
      return NextResponse.json({ error: "Domain is required" }, { status: 400 });
    }

    const resp = await fetch(`${BACKEND_URL}/api/testssl`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ host: domain, port: 443, asset_id: assetId || null }),
    });

    const data = await resp.json();
    if (!resp.ok) {
      return NextResponse.json(
        { error: data?.detail || "Failed to execute TLS scan on backend" },
        { status: resp.status }
      );
    }
    return NextResponse.json(data);
  } catch (error) {
    console.error("SSL Scan proxy error:", error);
    return NextResponse.json(
      { error: "Failed to execute SSL scan on backend" },
      { status: 500 }
    );
  }
}
