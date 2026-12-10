import { NextResponse } from "next/server";

export const dynamic = "force-dynamic";
export const revalidate = 0;

const BACKEND_URL = process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8000";

export async function GET(request: Request) {
  try {
    const { search } = new URL(request.url);
    const resp = await fetch(`${BACKEND_URL}/api/global-data${search}`, {
      cache: "no-store",
    });
    const data = await resp.json();
    return NextResponse.json(data, { status: resp.status });
  } catch (error) {
    console.error("Failed to fetch live global-data from backend:", error);
    return NextResponse.json(
      { error: "Failed to fetch live data from backend" },
      { status: 500 }
    );
  }
}
