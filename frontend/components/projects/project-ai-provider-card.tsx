"use client";

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { CheckCircle2, KeyRound, Loader2, Pencil, PlugZap, Power, Trash2 } from "lucide-react";
import { IconAction, RowActionsMenu } from "@/components/common/row-actions";
import { DropdownMenuItem, DropdownMenuSeparator } from "@/components/ui/dropdown-menu";

import { ApiError } from "@/lib/api/client";
import {
  activateProjectAiProvider,
  createProjectAiProvider,
  deleteProjectAiProvider,
  getAiSettings,
  listProjectAiProviders,
  testProjectAiProvider,
  updateProjectAiProvider,
  type AiProvider,
  type AiProviderConfig,
} from "@/lib/api/ai";
import { queryKeys } from "@/lib/api/query-keys";
import { AiModelSelect } from "@/components/common/ai-model-select";
import { ConfirmDialog } from "@/components/common/confirm-dialog";
import { KeyStorageBadge, KeyVaultNote } from "@/components/common/key-storage-badge";
import { PricingOverrideFields, toPrice } from "@/components/common/pricing-override-fields";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";

/** Same list the backend accepts. Self-hosted ones need no key. */
const PROVIDERS: { value: AiProvider; label: string; keyless?: boolean }[] = [
  { value: "anthropic", label: "Anthropic" },
  { value: "openai", label: "OpenAI" },
  { value: "gemini", label: "Google Gemini" },
  { value: "groq", label: "Groq" },
  { value: "openrouter", label: "OpenRouter" },
  { value: "commandcode", label: "CommandCode" },
  { value: "deepseek", label: "DeepSeek" },
  { value: "custom", label: "Custom OpenAI-compatible", keyless: true },
];

const BLANK = {
  name: "",
  provider: "anthropic" as AiProvider,
  model_name: "",
  api_key: "",
  base_url: "",
  input_cost: "",
  output_cost: "",
};

export function ProjectAiProviderCard({
  projectId,
  canManage,
}: {
  projectId: string;
  canManage: boolean;
}) {
  const queryClient = useQueryClient();
  const settings = useQuery({ queryKey: queryKeys.ai.settings(), queryFn: getAiSettings });
  const providers = useQuery({
    queryKey: queryKeys.projects.aiProviders(projectId),
    // Only meaningful once BYOK is on; skipping the call keeps a normal workspace's settings
    // page down to the requests it actually needs.
    enabled: settings.data?.project_byok_enabled === true,
    queryFn: () => listProjectAiProviders(projectId),
  });

  const [form, setForm] = useState(BLANK);
  const [editingId, setEditingId] = useState<string | null>(null);
  // Kept after close so the dialog text doesn't blank while it animates out.
  const [removeTarget, setRemoveTarget] = useState<AiProviderConfig | null>(null);
  const [removeOpen, setRemoveOpen] = useState(false);

  const invalidate = () => {
    queryClient.invalidateQueries({ queryKey: queryKeys.projects.aiProviders(projectId) });
    queryClient.invalidateQueries({ queryKey: queryKeys.projects.aiUsage(projectId) });
  };
  const fail = (fallback: string) => (err: unknown) =>
    toast.error(err instanceof ApiError ? err.message : fallback);

  const save = useMutation({
    mutationFn: () => {
      const base = {
        name: form.name.trim() || `${form.provider} key`,
        provider: form.provider,
        model_name: form.model_name.trim(),
        base_url: form.base_url.trim() || undefined,
        input_cost_per_million: toPrice(form.input_cost),
        output_cost_per_million: toPrice(form.output_cost),
      };
      if (editingId) {
        // api_key omitted (not empty-string) means "keep the stored key" — see the backend's
        // omitted-vs-clear semantics.
        return updateProjectAiProvider(projectId, editingId, {
          ...base,
          api_key: form.api_key.trim() || undefined,
        });
      }
      return createProjectAiProvider(projectId, { ...base, api_key: form.api_key.trim() });
    },
    onSuccess: () => {
      invalidate();
      setForm(BLANK);
      setEditingId(null);
      toast.success(editingId ? "AI provider updated" : "AI provider added");
    },
    onError: fail("Failed to save the provider"),
  });

  const activate = useMutation({
    mutationFn: (id: string) => activateProjectAiProvider(projectId, id),
    onSuccess: () => {
      invalidate();
      toast.success("Provider activated");
    },
    onError: fail("Failed to activate the provider"),
  });

  const remove = useMutation({
    mutationFn: (id: string) => deleteProjectAiProvider(projectId, id),
    onSuccess: () => {
      invalidate();
      toast.success("AI provider removed");
    },
    onError: fail("Failed to remove the provider"),
  });

  const test = useMutation({
    mutationFn: (id: string) => testProjectAiProvider(projectId, id),
    onSuccess: () => toast.success("Connection successful"),
    onError: fail("Connection failed"),
  });

  // BYOK off = this project runs on the portal-wide provider and there is nothing to configure.
  if (!settings.data?.project_byok_enabled) return null;

  const keyless = PROVIDERS.find((p) => p.value === form.provider)?.keyless === true;
  const rows = providers.data ?? [];
  const startEdit = (config: AiProviderConfig) => {
    setEditingId(config.id);
    setForm({
      name: config.name,
      provider: config.provider,
      model_name: config.model_name ?? "",
      api_key: "",
      base_url: config.base_url ?? "",
      input_cost: config.input_cost_per_million?.toString() ?? "",
      output_cost: config.output_cost_per_million?.toString() ?? "",
    });
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-sm font-normal text-muted-foreground">
          AI Provider (BYOK)
        </CardTitle>
        <p className="text-sm text-muted-foreground">
          This project runs AI analysis, auto-fix and compliance on its own key. Its usage is
          billed to you and never falls back to the portal&apos;s provider — without a key here,
          AI features are unavailable for this project.
        </p>
      </CardHeader>
      <CardContent className="space-y-6">
        {providers.isLoading ? (
          <Skeleton className="h-20 w-full" />
        ) : rows.length === 0 ? (
          <p className="text-sm text-muted-foreground">No provider configured yet.</p>
        ) : (
          <ul className="divide-y rounded-md border">
            {rows.map((config) => (
              <li key={config.id} className="flex flex-wrap items-center gap-3 p-3">
                <div className="min-w-0 flex-1">
                  <p className="flex items-center gap-2 text-sm font-medium">
                    {config.name}
                    {config.is_active && (
                      <Badge variant="secondary" className="gap-1">
                        <CheckCircle2 className="size-3" />
                        Active
                      </Badge>
                    )}
                  </p>
                  <p className="flex flex-wrap items-center gap-x-1.5 gap-y-1 text-xs text-muted-foreground">
                    <span className="truncate">
                      {config.provider}
                      {config.model_name ? ` · ${config.model_name}` : ""} ·
                    </span>
                    {config.has_api_key ? (
                      <span className="inline-flex items-center gap-1">
                        <KeyRound className="size-3" />
                        •••• configured
                      </span>
                    ) : (
                      "no key"
                    )}
                    <KeyStorageBadge
                      storage={config.key_storage}
                      secretName={config.key_vault_secret_name}
                    />
                  </p>
                </div>
                {canManage && (
                  <div className="flex shrink-0 items-center gap-1">
                    <IconAction
                      variant="outline"
                      label={test.isPending ? "Testing…" : "Test connection"}
                      onClick={() => test.mutate(config.id)}
                      disabled={test.isPending}
                    >
                      {test.isPending ? <Loader2 className="animate-spin" /> : <PlugZap />}
                    </IconAction>
                    <RowActionsMenu label={`Actions for ${config.name}`}>
                      {!config.is_active && (
                        <DropdownMenuItem onClick={() => activate.mutate(config.id)} disabled={activate.isPending}>
                          <Power /> Activate
                        </DropdownMenuItem>
                      )}
                      <DropdownMenuItem onClick={() => startEdit(config)}>
                        <Pencil /> Edit
                      </DropdownMenuItem>
                      <DropdownMenuSeparator />
                      <DropdownMenuItem
                        variant="destructive"
                        onClick={() => {
                          setRemoveTarget(config);
                          setRemoveOpen(true);
                        }}
                        disabled={remove.isPending}
                      >
                        <Trash2 /> Remove
                      </DropdownMenuItem>
                    </RowActionsMenu>
                  </div>
                )}
              </li>
            ))}
          </ul>
        )}

        {canManage && (
          <div className="space-y-4 border-t pt-4">
            <p className="text-sm font-medium">
              {editingId ? "Edit provider" : "Add a provider"}
            </p>
            <div className="grid gap-4 sm:grid-cols-2">
              <div className="space-y-2">
                <Label htmlFor="byok-name">Label</Label>
                <Input
                  id="byok-name"
                  value={form.name}
                  placeholder="Team Anthropic key"
                  onChange={(e) => setForm({ ...form, name: e.target.value })}
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="byok-provider">Provider</Label>
                <Select
                  value={form.provider}
                  onValueChange={(v) => v && setForm({ ...form, provider: v as AiProvider, model_name: "" })}
                >
                  <SelectTrigger id="byok-provider">
                    <SelectValue>
                      {PROVIDERS.find((p) => p.value === form.provider)?.label}
                    </SelectValue>
                  </SelectTrigger>
                  <SelectContent>
                    {PROVIDERS.filter(
                      (p) => p.value === "anthropic" || p.value === "openai" || p.value === form.provider
                    ).map((p) => (
                      <SelectItem key={p.value} value={p.value}>
                        {p.label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-2">
                <Label htmlFor="byok-model">Model</Label>
                <AiModelSelect
                  id="byok-model"
                  provider={form.provider}
                  value={form.model_name}
                  onChange={(m) => setForm({ ...form, model_name: m })}
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="byok-key">API key</Label>
                <Input
                  id="byok-key"
                  type="password"
                  autoComplete="off"
                  value={form.api_key}
                  placeholder={
                    keyless
                      ? "Not required for this provider"
                      : editingId
                        ? "Leave blank to keep the stored key"
                        : "sk-…"
                  }
                  disabled={keyless}
                  onChange={(e) => setForm({ ...form, api_key: e.target.value })}
                />
                {!keyless && <KeyVaultNote />}
              </div>
              {(keyless || form.base_url) && (
                <div className="space-y-2 sm:col-span-2">
                  <Label htmlFor="byok-base-url">Base URL</Label>
                  <Input
                    id="byok-base-url"
                    value={form.base_url}
                    placeholder="http://localhost:1234/v1"
                    onChange={(e) => setForm({ ...form, base_url: e.target.value })}
                  />
                </div>
              )}
              <PricingOverrideFields
                idPrefix="byok"
                className="sm:col-span-2"
                input={{ value: form.input_cost, onChange: (e) => setForm({ ...form, input_cost: e.target.value }) }}
                output={{ value: form.output_cost, onChange: (e) => setForm({ ...form, output_cost: e.target.value }) }}
              />
            </div>
            <div className="flex gap-2">
              <Button
                onClick={() => save.mutate()}
                disabled={
                  save.isPending ||
                  !form.model_name.trim() ||
                  (!editingId && !keyless && !form.api_key.trim())
                }
              >
                {save.isPending ? "Saving…" : editingId ? "Save changes" : "Add provider"}
              </Button>
              {editingId && (
                <Button
                  variant="outline"
                  onClick={() => {
                    setEditingId(null);
                    setForm(BLANK);
                  }}
                >
                  Cancel
                </Button>
              )}
            </div>
          </div>
        )}
      </CardContent>
      <ConfirmDialog
        open={removeOpen}
        onOpenChange={setRemoveOpen}
        title="Remove this project's AI key?"
        description={`"${removeTarget?.name ?? ""}" will be removed. ${
          removeTarget?.is_active
            ? "This project will have no AI provider. AI analysis, auto-fix and compliance narratives stop until you add another key. It does not fall back to the portal's provider."
            : ""
        }`.trim()}
        confirmLabel="Remove key"
        pendingLabel="Removing…"
        pending={remove.isPending}
        onConfirm={() =>
          removeTarget && remove.mutate(removeTarget.id, { onSettled: () => setRemoveOpen(false) })
        }
      />
    </Card>
  );
}
