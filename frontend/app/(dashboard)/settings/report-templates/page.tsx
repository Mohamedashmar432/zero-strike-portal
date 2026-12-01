"use client";

import { ReportTemplatePreview } from "@/components/reports/report-template-picker";

export default function ReportTemplatesSettingsPage() {
  return (
    <div className="max-w-2xl space-y-6">
      <div>
        <h2 className="text-lg font-semibold">Report Templates</h2>
        <p className="text-sm text-muted-foreground">The layout of generated PDF reports.</p>
      </div>
      <ReportTemplatePreview />
    </div>
  );
}
