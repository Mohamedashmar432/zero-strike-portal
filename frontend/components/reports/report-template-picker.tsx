"use client";

import { reportTemplatePreviewUrl } from "@/lib/api/report-templates";

// Executive is the only report template (Standard was retired), so there is nothing to choose: this
// shows what every PDF report looks like, rendered from fixed sample data by the backend's preview page.
// Used in Settings > Report Templates and a project's Settings tab.
export function ReportTemplatePreview() {
  return (
    <div className="space-y-2">
      <p className="text-sm font-medium">Executive</p>
      <p className="text-xs text-muted-foreground">
        Every PDF report uses the Executive layout: branded cover page, risk banner, and OWASP compliance grid.
      </p>
      <div className="h-80 w-full max-w-xl overflow-hidden rounded-lg border border-border bg-white">
        {/* sandbox="": the preview is static HTML; it gets no scripts, forms or same-origin access. */}
        <iframe
          sandbox=""
          src={reportTemplatePreviewUrl("executive")}
          title="Executive report preview"
          className="h-[800px] w-[250%] origin-top-left scale-[0.4]"
        />
      </div>
    </div>
  );
}
