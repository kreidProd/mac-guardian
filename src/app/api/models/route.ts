import { NextRequest, NextResponse } from 'next/server';
import {
  discoverDiskOllamaModels,
  readGuardianConfig,
  writeGuardianConfig,
} from '@/lib/scans';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function GET() {
  const cfg = readGuardianConfig();
  const diskModels = discoverDiskOllamaModels(cfg.offlineModelGuide);
  return NextResponse.json({
    ...cfg,
    diskModels,
  });
}

export async function POST(req: NextRequest) {
  const body = await req.json();
  const cfg = readGuardianConfig();

  if (typeof body.activeModel === 'string' && body.activeModel.trim()) {
    cfg.activeModel = body.activeModel.trim();
  }
  if (body.modelRoles && typeof body.modelRoles === 'object') {
    cfg.modelRoles = { ...cfg.modelRoles, ...body.modelRoles };
  }

  writeGuardianConfig(cfg);
  return NextResponse.json({ ok: true, config: cfg });
}
