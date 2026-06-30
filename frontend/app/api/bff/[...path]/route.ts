import { NextRequest } from "next/server";

import { handleBffRequest } from "../../../../lib/server/bff";

export const dynamic = "force-dynamic";

type RouteContext = {
  params: {
    path?: string[];
  };
};

export async function GET(request: NextRequest, context: RouteContext) {
  return handleBffRequest(request, context.params.path ?? []);
}

export async function POST(request: NextRequest, context: RouteContext) {
  return handleBffRequest(request, context.params.path ?? []);
}

export async function PATCH(request: NextRequest, context: RouteContext) {
  return handleBffRequest(request, context.params.path ?? []);
}

export async function PUT(request: NextRequest, context: RouteContext) {
  return handleBffRequest(request, context.params.path ?? []);
}

export async function DELETE(request: NextRequest, context: RouteContext) {
  return handleBffRequest(request, context.params.path ?? []);
}
