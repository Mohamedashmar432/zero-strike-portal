"use client";

import { ProjectComplianceFrameworksSection } from "@/components/projects/project-compliance-frameworks-section";

export function ProjectComplianceTab({ projectId, canRun }: { projectId: string; canRun: boolean }) {
  return (
    <div className="space-y-6">
      <ProjectComplianceFrameworksSection projectId={projectId} canRun={canRun} />
    </div>
  );
}
