import { NextResponse } from 'next/server';
import {
  getMachineMetadata,
  listScanDates,
  readGuardianConfig,
  readScanDetail,
  summarizeScanDate,
} from '@/lib/scans';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function GET() {
  const cfg = readGuardianConfig();
  const dates = listScanDates();
  const latest = dates[0] ? readScanDetail(dates[0]) : null;

  return NextResponse.json({
    appName: cfg.appName,
    activeModel: cfg.activeModel,
    modelRoles: cfg.modelRoles,
    machine: getMachineMetadata(),
    totalScans: dates.length,
    scans: dates.map(summarizeScanDate),
    latest,
  });
}
