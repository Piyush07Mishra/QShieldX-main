import { NextResponse } from "next/server";

const BACKEND_URL = process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8000";

export async function DELETE(
  _request: Request,
  { params }: { params: Promise<{ id: string }> }
) {
  try {
    const { id } = await params;
    const resp = await fetch(`${BACKEND_URL}/api/targets/${id}`, {
      method: "DELETE",
    });
    const data = await resp.json();
    return NextResponse.json(data, { status: resp.status });
  } catch (error: any) {
    console.error("Failed to delete target:", error);
    return NextResponse.json(
      { error: "Failed to process target deletion" },
      { status: 500 }
    );
  }
}
