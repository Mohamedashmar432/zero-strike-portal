const API_BASE_URL = process.env.NEXT_PUBLIC_API_BASE_URL ?? "/api/v1";

// Executive is the only report template; Standard was retired.
export type ReportTemplateId = "executive";

// No auth required (sample data only) — used directly as an <iframe src>.
export function reportTemplatePreviewUrl(template: ReportTemplateId) {
  return `${API_BASE_URL}/report-templates/${template}/preview`;
}
