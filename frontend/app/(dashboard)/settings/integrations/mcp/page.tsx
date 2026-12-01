"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent, type ReactNode } from "react";
import { toast } from "sonner";
import { CopyCommand } from "@/components/common/copy-command";
import { EmptyState } from "@/components/common/empty-state";
import { IntegrationsTable } from "@/components/settings/integrations/integrations-table";
import { useConnectedAppIntegrations } from "@/components/settings/integrations/use-connected-app-integrations";
import { useMcpTokenIntegrations } from "@/components/settings/integrations/use-mcp-token-integrations";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { ApiError } from "@/lib/api/client";
import { queryKeys } from "@/lib/api/query-keys";
import { getWorkspaceSettings, updateWorkspaceSettings } from "@/lib/api/workspace-settings";
import { MCP_EXPIRY_CHOICES, mcpServerOrigin } from "@/lib/api/mcp-tokens";
import { userMcpUrl } from "@/lib/api/oauth";
import { useAuth } from "@/providers/auth-provider";

function Section({ title, description, children }: { title: string; description: string; children: ReactNode }) {
  return (
    <section className="space-y-3">
      <div>
        <h3 className="text-sm font-semibold">{title}</h3>
        <p className="max-w-2xl text-sm text-muted-foreground">{description}</p>
      </div>
      {children}
    </section>
  );
}

/** Admin kill switch for the user MCP. Off: every non-admin gets a temporary-maintenance refusal. */
function UserMcpSwitch({ enabled }: { enabled: boolean }) {
  const queryClient = useQueryClient();
  const save = useMutation({
    mutationFn: (on: boolean) => updateWorkspaceSettings({ user_mcp_enabled: on }),
    onSuccess: (updated) => {
      queryClient.setQueryData(queryKeys.settings.workspace(), updated);
      toast.success(updated.user_mcp_enabled ? "MCP enabled for all users" : "MCP disabled for non-admin users");
    },
    onError: (err) => toast.error(err instanceof ApiError ? err.message : "Failed to save"),
  });
  return (
    <div className="flex max-w-2xl items-start justify-between gap-4 rounded-lg border border-border/70 p-4">
      <div>
        <p id="user-mcp-label" className="text-sm font-medium">
          MCP access for users {enabled ? "is on" : "is off"}
        </p>
        <p className="text-xs text-muted-foreground">
          Off: members see &quot;MCP is disabled for now, temporary maintenance&quot; when they connect, and connected
          apps stop working at once. Portal admins are never blocked.
        </p>
      </div>
      <Switch
        aria-labelledby="user-mcp-label"
        checked={enabled}
        disabled={save.isPending}
        onCheckedChange={(on) => save.mutate(on)}
      />
    </div>
  );
}

export default function McpIntegrationsPage() {
  const { user } = useAuth();
  const isAdmin = user?.role === "admin";
  const apps = useConnectedAppIntegrations();
  const tokens = useMcpTokenIntegrations(isAdmin);
  const { data: ws } = useQuery({ queryKey: queryKeys.settings.workspace(), queryFn: getWorkspaceSettings });
  const mcpOn = ws?.user_mcp_enabled ?? false;
  const [label, setLabel] = useState("");
  const [days, setDays] = useState<number>(30);

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!label.trim()) return;
    tokens.issue({ label, days }, { onSuccess: () => setLabel("") });
  };

  return (
    <div className="space-y-8">
      <Section
        title="Connected apps"
        description="AI clients you have allowed to read your projects. They see only what you can see, read-only, and you can cut them off here at any time."
      >
        {isAdmin && ws && <UserMcpSwitch enabled={mcpOn} />}
        {!isAdmin && ws && !mcpOn ? (
          <div role="status" className="max-w-2xl rounded-sm border-l-2 border-severity-medium bg-severity-medium-tint px-3 py-2 text-sm text-severity-medium">
            MCP is disabled for now: this module is under temporary maintenance. Connecting an AI client will not work
            until a portal admin turns it back on.
          </div>
        ) : (
          <div className="max-w-2xl space-y-1.5">
            <p className="text-xs text-muted-foreground">
              In Claude, ChatGPT or any MCP client, add a remote connector with this URL, then sign in and approve when
              asked.
            </p>
            <CopyCommand>{userMcpUrl(mcpServerOrigin())}</CopyCommand>
          </div>
        )}
        <IntegrationsTable
          rows={apps.rows}
          isLoading={apps.isLoading}
          isError={apps.isError}
          emptyState={<EmptyState title="No connected apps." />}
        />
      </Section>

      {isAdmin && (
        <Section
          title="Admin access tokens"
          description="Personal tokens that let an AI agent (Claude Code, Claude Desktop) read this portal's logs, queues and audit trail. Read-only; every call is audited; access ends the moment your admin role does."
        >
          <form onSubmit={submit} className="flex flex-wrap items-end gap-3">
            <div className="space-y-2">
              <Label htmlFor="mcp-label">Label</Label>
              <Input
                id="mcp-label"
                value={label}
                maxLength={80}
                placeholder="e.g. my laptop"
                onChange={(e) => setLabel(e.target.value)}
                className="w-64"
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="mcp-expiry">Expires in</Label>
              <select
                id="mcp-expiry"
                value={days}
                onChange={(e) => setDays(Number(e.target.value))}
                className="h-9 rounded-md border border-input bg-background px-3 text-sm"
              >
                {MCP_EXPIRY_CHOICES.map((d) => (
                  <option key={d} value={d}>
                    {d} days
                  </option>
                ))}
              </select>
            </div>
            <Button type="submit" disabled={!label.trim() || tokens.isIssuing}>
              {tokens.isIssuing ? "Issuing…" : "Issue token"}
            </Button>
          </form>
          <IntegrationsTable
            rows={tokens.rows}
            isLoading={tokens.isLoading}
            isError={tokens.isError}
            emptyState={<EmptyState title="No MCP tokens issued." />}
          />
        </Section>
      )}

      {apps.dialogs}
      {tokens.dialogs}
    </div>
  );
}
