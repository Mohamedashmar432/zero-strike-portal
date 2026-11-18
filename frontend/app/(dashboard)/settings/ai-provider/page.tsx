"use client";

import { zodResolver } from "@hookform/resolvers/zod";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Loader2, Pencil, PlugZap, PowerOff, Sparkles, Trash2 } from "lucide-react";
import { useState } from "react";
import { useForm, useWatch } from "react-hook-form";
import { toast } from "sonner";
import { RequireRole } from "@/components/auth/require-role";
import { AiModelSelect } from "@/components/common/ai-model-select";
import { DataTableCard } from "@/components/common/data-table-card";
import { ConfirmDialog } from "@/components/common/confirm-dialog";
import { EmptyState } from "@/components/common/empty-state";
import { KeyStorageBadge, KeyVaultNote } from "@/components/common/key-storage-badge";
import { PricingOverrideFields, toPrice } from "@/components/common/pricing-override-fields";
import { IconAction, RowActionsMenu } from "@/components/common/row-actions";
import { DropdownMenuItem, DropdownMenuSeparator } from "@/components/ui/dropdown-menu";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useHasRole } from "@/lib/hooks/use-has-role";
import {
  activateAiProvider,
  createAiProvider,
  deactivateAiProvider,
  deleteAiProvider,
  getAiPricingStatus,
  getAiSettings,
  listAiProviders,
  refreshAiPricing,
  testAiProviderConnection,
  updateAiProvider,
  updateAiSettings,
  type AiProvider,
  type AiProviderConfig,
  type CreateAiProviderInput,
  type TestAiProviderInput,
  type UpdateAiProviderInput,
} from "@/lib/api/ai";
import { ApiError } from "@/lib/api/client";
import { queryKeys } from "@/lib/api/query-keys";
import { formatRelativeTime } from "@/lib/utils";
import {
  AI_PROVIDERS,
  aiProviderFormSchema,
  type AiProviderFormValues,
} from "@/lib/validation/ai-provider.schema";

const PROVIDERS: { value: AiProvider; label: string }[] = [
  { value: "anthropic", label: "Anthropic" },
  { value: "openai", label: "OpenAI" },
  { value: "openrouter", label: "OpenRouter" },
  { value: "custom", label: "Custom" },
  { value: "commandcode", label: "Command Code AI" },
  { value: "groq", label: "Groq" },
  { value: "gemini", label: "Google Gemini" },
  { value: "deepseek", label: "DeepSeek" },
];

const PROVIDER_LABELS = Object.fromEntries(PROVIDERS.map((p) => [p.value, p.label])) as Record<
  AiProvider,
  string
>;

// Self-hosted providers need an endpoint; hosted ones ship a known default (mirrors the
// .refine in ai-provider.schema.ts).
// ponytail: only these are offered; others stay labelled so existing configs still render.
const VISIBLE_PROVIDERS: AiProvider[] = ["anthropic", "openai"];

const SELF_HOSTED_PROVIDERS: AiProvider[] = ["lmstudio", "custom"];

const tokenFormatter = new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 });
const costFormatter = new Intl.NumberFormat("en-US", { style: "currency", currency: "USD" });

type DialogTarget = { mode: "create" } | { mode: "edit"; provider: AiProviderConfig };

function AiProviderDialog({ target, onClose }: { target: DialogTarget | null; onClose: () => void }) {
  const queryClient = useQueryClient();
  const isEdit = target?.mode === "edit";

  const {
    register,
    handleSubmit,
    setValue,
    setError,
    clearErrors,
    reset,
    control,
    formState: { errors },
  } = useForm<AiProviderFormValues>({
    resolver: zodResolver(aiProviderFormSchema),
    defaultValues: { name: "", provider: "anthropic", model_name: "", base_url: "", api_key: "", input_cost: "", output_cost: "" },
    // Keeps the form synced to whichever row (or blank create) is being targeted -- same
    // idiom as the old single-settings form, keyed off `target` instead of query data.
    // api_key is always left blank: the raw/encrypted key is never returned by the backend.
    values: target
      ? target.mode === "edit"
        ? {
            name: target.provider.name,
            provider: target.provider.provider,
            model_name: target.provider.model_name ?? "",
            base_url: target.provider.base_url ?? "",
            api_key: "",
            input_cost: target.provider.input_cost_per_million?.toString() ?? "",
            output_cost: target.provider.output_cost_per_million?.toString() ?? "",
          }
        : { name: "", provider: "anthropic", model_name: "", base_url: "", api_key: "", input_cost: "", output_cost: "" }
      : undefined,
  });

  const model = useWatch({ control, name: "model_name" });

  // Mirrors the RHF-registered `provider` field so the Select can be controlled without
  // react-hook-form's `watch()` (same pattern as the old single-settings form and
  // components/repos/credential-form.tsx). Synced from `target` during render rather than
  // in an effect -- see
  // https://react.dev/learn/you-might-not-need-an-effect#adjusting-some-state-when-a-prop-changes.
  const [provider, setProvider] = useState<AiProvider>(
    target?.mode === "edit" ? target.provider.provider : "anthropic"
  );
  const [syncedFrom, setSyncedFrom] = useState(target);
  if (target !== syncedFrom) {
    setSyncedFrom(target);
    setProvider(target?.mode === "edit" ? target.provider.provider : "anthropic");
  }

  function buildTestInput(values: AiProviderFormValues): TestAiProviderInput {
    return {
      id: target?.mode === "edit" ? target.provider.id : undefined,
      provider: values.provider,
      model_name: values.model_name,
      api_key: values.api_key || undefined,
      base_url: values.base_url || undefined,
    };
  }

  const test = useMutation({
    mutationFn: (input: TestAiProviderInput) => testAiProviderConnection(input),
    onSuccess: () => toast.success("Connection successful"),
    onError: (err) => toast.error(err instanceof ApiError ? err.message : "Connection test failed"),
  });

  const create = useMutation({
    mutationFn: (input: CreateAiProviderInput) => createAiProvider(input),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: queryKeys.ai.providers.all() });
      queryClient.invalidateQueries({ queryKey: queryKeys.ai.status() });
      reset();
      onClose();
      toast.success("AI provider added");
    },
    onError: (err) => toast.error(err instanceof ApiError ? err.message : "Failed to add provider"),
  });

  const update = useMutation({
    mutationFn: ({ id, input }: { id: string; input: UpdateAiProviderInput }) => updateAiProvider(id, input),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: queryKeys.ai.providers.all() });
      queryClient.invalidateQueries({ queryKey: queryKeys.ai.status() });
      reset();
      onClose();
      toast.success("AI provider updated");
    },
    onError: (err) => toast.error(err instanceof ApiError ? err.message : "Failed to update provider"),
  });

  function onSubmit(values: AiProviderFormValues) {
    if (!isEdit && !values.api_key) {
      setError("api_key", { message: "An API key is required" });
      return;
    }
    clearErrors("api_key");
    if (target?.mode === "edit") {
      update.mutate({
        id: target.provider.id,
        input: {
          name: values.name,
          provider: values.provider,
          model_name: values.model_name,
          base_url: values.base_url || undefined,
          api_key: values.api_key || undefined,
          input_cost_per_million: toPrice(values.input_cost),
          output_cost_per_million: toPrice(values.output_cost),
        },
      });
    } else {
      create.mutate({
        name: values.name,
        provider: values.provider,
        model_name: values.model_name,
        base_url: values.base_url || undefined,
        api_key: values.api_key ?? "",
        input_cost_per_million: toPrice(values.input_cost),
        output_cost_per_million: toPrice(values.output_cost),
      });
    }
  }

  const isSaving = create.isPending || update.isPending;

  return (
    <Dialog open={target !== null} onOpenChange={(open) => !open && onClose()}>
      <DialogContent>
        <form onSubmit={handleSubmit(onSubmit)}>
          <DialogHeader>
            <DialogTitle>{isEdit ? "Edit provider" : "Add provider"}</DialogTitle>
            <DialogDescription>
              {isEdit
                ? "Update this provider's configuration. Leave the API key blank to keep the one already saved."
                : "Configure another AI provider for finding analysis. You can add several and switch which one is active."}
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-4 py-4">
            <div className="space-y-2">
              <Label htmlFor="ai-provider-name">Name</Label>
              <Input id="ai-provider-name" autoComplete="off" {...register("name")} />
              {errors.name && <p className="text-sm text-destructive">{errors.name.message}</p>}
            </div>
            <div className="space-y-2">
              <Label htmlFor="ai-provider-select">Provider</Label>
              <Select
                value={provider}
                onValueChange={(value) => {
                  if (!value) return;
                  const next = value as AiProvider;
                  setProvider(next);
                  setValue("provider", next, { shouldValidate: true });
                  // Model ids belong to one provider; carrying one across is always wrong.
                  if (next !== provider) setValue("model_name", "");
                }}
              >
                <SelectTrigger id="ai-provider-select" className="w-full">
                  <SelectValue>{PROVIDER_LABELS[provider]}</SelectValue>
                </SelectTrigger>
                <SelectContent>
                  {PROVIDERS.filter((p) => VISIBLE_PROVIDERS.includes(p.value) || p.value === provider).map((p) => (
                    <SelectItem key={p.value} value={p.value}>
                      {p.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-2">
              <Label htmlFor="ai-provider-model">Model name</Label>
              <AiModelSelect
                id="ai-provider-model"
                provider={provider}
                value={model ?? ""}
                onChange={(m) => setValue("model_name", m, { shouldValidate: true })}
              />
              {errors.model_name && <p className="text-sm text-destructive">{errors.model_name.message}</p>}
            </div>
            <div className="space-y-2">
              <Label htmlFor="ai-provider-base-url">
                Base URL{SELF_HOSTED_PROVIDERS.includes(provider) ? "" : " (optional)"}
              </Label>
              <Input
                id="ai-provider-base-url"
                placeholder="http://localhost:1234/v1"
                autoComplete="off"
                {...register("base_url")}
              />
              {errors.base_url && <p className="text-sm text-destructive">{errors.base_url.message}</p>}
            </div>
            <div className="space-y-2">
              <Label htmlFor="ai-provider-api-key">API key</Label>
              <Input
                id="ai-provider-api-key"
                type="password"
                autoComplete="off"
                placeholder={
                  target?.mode === "edit" && target.provider.has_api_key
                    ? "•••• saved — leave blank to keep"
                    : undefined
                }
                {...register("api_key")}
              />
              {errors.api_key && <p className="text-sm text-destructive">{errors.api_key.message}</p>}
              <KeyVaultNote />
            </div>
            <PricingOverrideFields idPrefix="ai-provider" input={register("input_cost")} output={register("output_cost")} />
            {(errors.input_cost || errors.output_cost) && (
              <p className="text-sm text-destructive">{(errors.input_cost ?? errors.output_cost)?.message}</p>
            )}
          </div>
          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              disabled={test.isPending}
              onClick={handleSubmit((values) => test.mutate(buildTestInput(values)))}
            >
              {test.isPending ? "Testing…" : "Test connection"}
            </Button>
            <Button type="submit" disabled={isSaving}>
              {isSaving ? "Saving…" : isEdit ? "Save changes" : "Add provider"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function AiProvidersPanel() {
  const queryClient = useQueryClient();
  const [dialogTarget, setDialogTarget] = useState<DialogTarget | null>(null);
  // Kept after close so the dialog text doesn't blank while it animates out.
  const [deleteTarget, setDeleteTarget] = useState<AiProviderConfig | null>(null);
  const [deleteOpen, setDeleteOpen] = useState(false);

  const { data, isLoading } = useQuery({
    queryKey: queryKeys.ai.providers.all(),
    queryFn: listAiProviders,
  });

  const activate = useMutation({
    mutationFn: (id: string) => activateAiProvider(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: queryKeys.ai.providers.all() });
      queryClient.invalidateQueries({ queryKey: queryKeys.ai.status() });
      toast.success("Provider activated");
    },
    onError: (err) => toast.error(err instanceof ApiError ? err.message : "Failed to activate provider"),
  });

  const deactivate = useMutation({
    mutationFn: () => deactivateAiProvider(),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: queryKeys.ai.providers.all() });
      queryClient.invalidateQueries({ queryKey: queryKeys.ai.status() });
      toast.success("Provider deactivated");
    },
    onError: (err) => toast.error(err instanceof ApiError ? err.message : "Failed to deactivate provider"),
  });

  const remove = useMutation({
    mutationFn: (id: string) => deleteAiProvider(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: queryKeys.ai.providers.all() });
      queryClient.invalidateQueries({ queryKey: queryKeys.ai.status() });
      toast.success("AI provider deleted");
    },
    onError: (err) => toast.error(err instanceof ApiError ? err.message : "Failed to delete provider"),
  });

  const test = useMutation({
    mutationFn: (input: TestAiProviderInput) => testAiProviderConnection(input),
    onSuccess: () => toast.success("Connection successful"),
    onError: (err) => toast.error(err instanceof ApiError ? err.message : "Connection test failed"),
  });

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between gap-4">
        <p className="text-sm text-muted-foreground">
          Configure one or more AI providers for finding analysis. Only one provider is active at a time.
        </p>
        <Button onClick={() => setDialogTarget({ mode: "create" })}>Add provider</Button>
      </div>
      <PricingStatus />
      <DataTableCard
        isLoading={isLoading}
        isError={false}
        isEmpty={!!data && data.length === 0}
        emptyState={
          <EmptyState
            icon={Sparkles}
            title="No AI providers configured"
            description="Add a provider to enable AI-assisted finding analysis."
            action={<Button onClick={() => setDialogTarget({ mode: "create" })}>Add provider</Button>}
          />
        }
      >
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Name</TableHead>
              <TableHead>Provider / Model</TableHead>
              <TableHead>Status</TableHead>
              <TableHead>Usage</TableHead>
              <TableHead />
            </TableRow>
          </TableHeader>
          <TableBody>
            {data?.map((p) => (
              <TableRow key={p.id}>
                <TableCell>{p.name}</TableCell>
                <TableCell>
                  <div className="space-y-1">
                    <Badge variant="secondary">{PROVIDER_LABELS[p.provider]}</Badge>
                    {p.blocked_by_policy && <Badge variant="destructive">Blocked by workspace policy</Badge>}
                    <p className="font-mono text-xs text-muted-foreground">{p.model_name ?? "—"}</p>
                    <KeyStorageBadge storage={p.key_storage} secretName={p.key_vault_secret_name} />
                  </div>
                </TableCell>
                <TableCell>
                  {p.is_active ? (
                    <Badge className="bg-status-success text-background">Active</Badge>
                  ) : p.blocked_by_policy ? (
                    <span className="text-xs text-muted-foreground">Cannot activate</span>
                  ) : (
                    <Button
                      size="sm"
                      onClick={() => activate.mutate(p.id)}
                      disabled={activate.isPending && activate.variables === p.id}
                    >
                      {activate.isPending && activate.variables === p.id ? "Activating…" : "Set Active"}
                    </Button>
                  )}
                </TableCell>
                <TableCell>
                  <div className="space-y-0.5 text-xs">
                    <p>
                      {p.total_requests} req
                      {p.total_failed_requests > 0 ? `, ${p.total_failed_requests} failed` : ""}
                    </p>
                    <p className="text-muted-foreground">
                      {tokenFormatter.format(p.total_prompt_tokens + p.total_completion_tokens)} tokens ·{" "}
                      {costFormatter.format(p.total_cost_usd)}
                    </p>
                    <p className="text-muted-foreground">
                      {p.last_used_at ? formatRelativeTime(p.last_used_at) : "Never used"}
                    </p>
                  </div>
                </TableCell>
                <TableCell>
                  <div className="flex items-center justify-end gap-1">
                    <IconAction
                      variant="outline"
                      label={test.isPending && test.variables?.id === p.id ? "Testing…" : "Test connection"}
                      onClick={() =>
                        test.mutate({
                          id: p.id,
                          provider: p.provider,
                          model_name: p.model_name ?? "",
                          base_url: p.base_url ?? undefined,
                        })
                      }
                      disabled={test.isPending && test.variables?.id === p.id}
                    >
                      {test.isPending && test.variables?.id === p.id ? (
                        <Loader2 className="animate-spin" />
                      ) : (
                        <PlugZap />
                      )}
                    </IconAction>
                    <RowActionsMenu label={`Actions for ${p.name}`}>
                      <DropdownMenuItem onClick={() => setDialogTarget({ mode: "edit", provider: p })}>
                        <Pencil /> Edit
                      </DropdownMenuItem>
                      {p.is_active && (
                        <DropdownMenuItem onClick={() => deactivate.mutate()} disabled={deactivate.isPending}>
                          <PowerOff /> {deactivate.isPending ? "Deactivating…" : "Deactivate"}
                        </DropdownMenuItem>
                      )}
                      <DropdownMenuSeparator />
                      <DropdownMenuItem
                        variant="destructive"
                        onClick={() => {
                          setDeleteTarget(p);
                          setDeleteOpen(true);
                        }}
                        disabled={remove.isPending && remove.variables === p.id}
                      >
                        <Trash2 /> Delete
                      </DropdownMenuItem>
                    </RowActionsMenu>
                  </div>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </DataTableCard>
      <AiProviderDialog target={dialogTarget} onClose={() => setDialogTarget(null)} />
      <ConfirmDialog
        open={deleteOpen}
        onOpenChange={setDeleteOpen}
        title="Delete AI provider?"
        description={`"${deleteTarget?.name ?? ""}" and its saved API key will be removed. ${
          deleteTarget?.is_active
            ? "It is the active provider, so AI features stop until another one is activated. "
            : ""
        }This cannot be undone.`}
        confirmLabel="Delete provider"
        pendingLabel="Deleting…"
        pending={remove.isPending}
        onConfirm={() =>
          deleteTarget && remove.mutate(deleteTarget.id, { onSettled: () => setDeleteOpen(false) })
        }
      />
    </div>
  );
}

/**
 * The workspace-wide "Project BYOK" switch. Deliberately spells out the consequence before the
 * admin flips it: turning it on cuts every project that hasn't added a key off from AI, which is
 * the intended isolation but is not something to discover from a support ticket.
 */
function ProjectByokPanel() {
  const queryClient = useQueryClient();
  const { data, isLoading } = useQuery({ queryKey: queryKeys.ai.settings(), queryFn: getAiSettings });
  const enabled = data?.project_byok_enabled ?? false;

  const toggle = useMutation({
    mutationFn: (next: boolean) => updateAiSettings({ project_byok_enabled: next }),
    onSuccess: (settings) => {
      queryClient.invalidateQueries({ queryKey: queryKeys.ai.settings() });
      toast.success(settings.project_byok_enabled ? "Project BYOK enabled" : "Project BYOK disabled");
    },
    onError: (err) =>
      toast.error(err instanceof ApiError ? err.message : "Failed to update the BYOK setting"),
  });

  return (
    <div className="rounded-lg border p-4">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="max-w-2xl space-y-1">
          <p className="flex items-center gap-2 text-sm font-medium">
            Project BYOK
            <Badge variant={enabled ? "default" : "secondary"}>{enabled ? "On" : "Off"}</Badge>
          </p>
          <p className="text-sm text-muted-foreground">
            {enabled
              ? "Each project runs AI on its own API key, fully isolated — a project's spend never touches the portal key, and a project with no key of its own has AI features disabled until it adds one."
              : "Every project shares the portal-wide provider below. Turn this on to let each project bring its own API key and be billed separately."}
          </p>
        </div>
        <Button
          variant={enabled ? "outline" : "default"}
          disabled={isLoading || toggle.isPending}
          onClick={() => toggle.mutate(!enabled)}
        >
          {toggle.isPending ? "Saving…" : enabled ? "Turn off" : "Turn on"}
        </Button>
      </div>
      {enabled && (
        <p className="mt-3 text-xs text-muted-foreground">
          Project owners configure their key under Project → Settings → AI Provider. Usage for every
          project is visible under Admin → AI Analytics.
        </p>
      )}
    </div>
  );
}

/**
 * Admin allowlist of AI providers. Nothing selected = unrestricted ("All providers"). Enforced by
 * the backend at call time, so a stored config for a provider removed here stays but stops serving.
 */
function AllowedProvidersPanel() {
  const queryClient = useQueryClient();
  const { data, isLoading } = useQuery({ queryKey: queryKeys.ai.settings(), queryFn: getAiSettings });
  const saved = data?.allowed_ai_providers ?? [];
  const [draft, setDraft] = useState<AiProvider[] | null>(null);
  const selected = draft ?? saved;
  const dirty = draft !== null && [...draft].sort().join() !== [...saved].sort().join();

  const save = useMutation({
    mutationFn: (next: AiProvider[]) =>
      updateAiSettings({ allowed_ai_providers: next.length ? next : null }),
    onSuccess: () => {
      setDraft(null);
      queryClient.invalidateQueries({ queryKey: queryKeys.ai.settings() });
      queryClient.invalidateQueries({ queryKey: queryKeys.ai.providers.all() });
      toast.success("Allowed AI providers updated");
    },
    onError: (err) =>
      toast.error(err instanceof ApiError ? err.message : "Failed to update allowed providers"),
  });

  const toggle = (value: AiProvider) =>
    setDraft(selected.includes(value) ? selected.filter((v) => v !== value) : [...selected, value]);

  return (
    <div className="rounded-lg border p-4">
      <div className="space-y-1">
        <p className="text-sm font-medium">Allowed AI providers</p>
        <p className="text-sm text-muted-foreground">
          {selected.length === 0
            ? "All providers"
            : `Only ${selected.map((v) => PROVIDER_LABELS[v] ?? v).join(", ")} may serve AI calls.`}{" "}
          Select none to allow every provider. Existing configurations for other providers are kept but
          stop being used.
        </p>
      </div>
      <div className="mt-3 flex flex-wrap gap-2">
        {AI_PROVIDERS.filter((v) => VISIBLE_PROVIDERS.includes(v) || selected.includes(v)).map((value) => (
          <Button
            key={value}
            size="sm"
            variant={selected.includes(value) ? "default" : "outline"}
            aria-pressed={selected.includes(value)}
            disabled={isLoading || save.isPending}
            onClick={() => toggle(value)}
          >
            {PROVIDER_LABELS[value] ?? value}
          </Button>
        ))}
      </div>
      <div className="mt-3">
        <Button size="sm" disabled={!dirty || save.isPending} onClick={() => save.mutate(selected)}>
          {save.isPending ? "Saving…" : "Save"}
        </Button>
      </div>
    </div>
  );
}

/** Where the cost figures come from, so an admin can tell a live price list from a stale bundled
 *  one -- the bundled copy is what silently priced newer models at $0 before. */
function PricingStatus() {
  const queryClient = useQueryClient();
  const { data } = useQuery({ queryKey: queryKeys.ai.pricing(), queryFn: getAiPricingStatus });
  const refresh = useMutation({
    mutationFn: refreshAiPricing,
    onSuccess: (fresh) => {
      queryClient.setQueryData(queryKeys.ai.pricing(), fresh);
      if (fresh.source === "remote" && !fresh.fallback_reason) toast.success("Price list updated");
      else toast.error("Could not download the live price list");
    },
    onError: (err) => toast.error(err instanceof ApiError ? err.message : "Failed to refresh prices"),
  });
  if (!data) return null;
  const live = data.source === "remote" && !data.fallback_reason;
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-hairline bg-card px-3 py-2 text-xs">
      <p className={live ? "text-muted-foreground" : "text-severity-medium"}>
        {live
          ? `Costs are priced from the live price list (${data.models.toLocaleString()} models)`
          : `Using the price list bundled with the backend (${data.models.toLocaleString()} models). Newer models may be unpriced${data.fallback_reason ? ` — ${data.fallback_reason}` : ""}`}
        {data.refreshed_at ? `, loaded ${formatRelativeTime(data.refreshed_at)}.` : "."} Custom pricing on a provider
        always takes precedence.
      </p>
      <Button size="xs" variant="outline" onClick={() => refresh.mutate()} disabled={refresh.isPending}>
        {refresh.isPending ? "Refreshing…" : "Refresh prices"}
      </Button>
    </div>
  );
}

export default function AiProviderSettingsPage() {
  const isAdmin = useHasRole("admin");
  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-lg font-semibold">AI Provider</h2>
        <p className="text-sm text-muted-foreground">
          Configure the AI providers used for finding analysis.
        </p>
      </div>
      <RequireRole role="admin">
        <div className="space-y-6">
          <ProjectByokPanel />
          <AllowedProvidersPanel />
          <AiProvidersPanel />
        </div>
      </RequireRole>
      {!isAdmin && (
        <EmptyState
          icon={Sparkles}
          title="Admins only"
          description="Only admins can configure the AI provider."
        />
      )}
    </div>
  );
}
