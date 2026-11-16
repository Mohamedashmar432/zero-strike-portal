"use client";

import { useQuery } from "@tanstack/react-query";
import { toast } from "sonner";
import { ApiError } from "@/lib/api/client";
import { downloadAccessReportCsv, getAccessReport } from "@/lib/api/access-report";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { roleLabel } from "@/lib/role-labels";

async function exportCsv(projectId: string) {
  try {
    const { blob, filename } = await downloadAccessReportCsv(projectId);
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename ?? "access-report.csv";
    a.click();
    URL.revokeObjectURL(url);
  } catch (err) {
    toast.error(err instanceof ApiError ? err.message : "Failed to export the access report");
  }
}

/** Who can reach this project, how they got in and when they were last active. Counts and dates only. */
export function ProjectAccessReportCard({ projectId }: { projectId: string }) {
  const report = useQuery({
    queryKey: ["projects", projectId, "access-report"],
    queryFn: () => getAccessReport(projectId),
  });

  return (
    <Card>
      <CardHeader className="flex flex-row items-center justify-between">
        <CardTitle className="text-sm font-normal text-muted-foreground">Access report</CardTitle>
        <Button variant="outline" size="sm" onClick={() => exportCsv(projectId)} disabled={!report.data}>
          Export CSV
        </Button>
      </CardHeader>
      <CardContent className="space-y-3">
        {report.isLoading && <Skeleton className="h-24 w-full" />}
        {report.isError && <p className="text-sm text-destructive">Could not load the access report.</p>}
        {report.data && (
          <>
            <p className="text-sm text-muted-foreground">
              API keys: {report.data.api_keys.active} active of {report.data.api_keys.total}
              {report.data.api_keys.last_used_at
                ? `, last used ${new Date(report.data.api_keys.last_used_at).toLocaleDateString()}`
                : ", never used"}
              . Key values are never shown.
            </p>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Member</TableHead>
                  <TableHead>Role</TableHead>
                  <TableHead>Joined</TableHead>
                  <TableHead>Last active</TableHead>
                  <TableHead>API keys</TableHead>
                  <TableHead>AI apps</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {report.data.members.map((m) => (
                  <TableRow key={m.member_id}>
                    <TableCell className="font-mono text-xs">{m.email}</TableCell>
                    <TableCell>
                      <Badge variant="secondary">{roleLabel(m.role)}</Badge>
                    </TableCell>
                    <TableCell>
                      {m.status === "pending" ? "Invite pending" : m.joined_via === "self" ? "Created project" : "Invited"}
                    </TableCell>
                    <TableCell>{m.last_activity_day ?? "Never"}</TableCell>
                    <TableCell>{m.api_keys_created}</TableCell>
                    <TableCell>{m.active_oauth_grants}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </>
        )}
      </CardContent>
    </Card>
  );
}
