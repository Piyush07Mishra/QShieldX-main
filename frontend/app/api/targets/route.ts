import { NextResponse } from "next/server";

export const maxDuration = 300;
const BACKEND_URL = process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8000";

export async function POST(request: Request) {
  try {
    const payload = await request.json();
    const authHeader = request.headers.get("authorization");

    const resp = await fetch(`${BACKEND_URL}/api/external-scan`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(authHeader ? { Authorization: authHeader } : {}),
      },
      body: JSON.stringify(payload),
    });

    const data = await resp.json();
    if (!resp.ok) {
      return NextResponse.json(
        { error: data?.detail || "External OSINT scan failed" },
        { status: resp.status }
      );
    }

    return NextResponse.json(data, { status: 201 });
  } catch (error: any) {
    console.error("Failed to execute external scan:", error);
    return NextResponse.json(
      { error: error?.message || "Failed to execute external scan" },
      { status: 500 }
    );
  }
}
