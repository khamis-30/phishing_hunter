import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Plus, X } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { api, ApiError, message } from "@/lib/api";
import { useMe, useMeta } from "@/lib/session";
import type { Brand, BrandInput, OwnedDomain } from "@/lib/types";
import { Button, Check, Dialog, Field, Input, Select, Textarea, Toggle } from "./ui";

const BLANK: BrandInput = {
  name: "",
  primary_domain: "",
  description: "",
  keywords: [],
  domains: [],
  monitoring: false,
  interval_hours: 24,
  use_ct: true,
  fetch_pages: true,
  techniques: null,
  tlds: null,
};
const words = (text: string) => text.split(/[\s,]+/).filter(Boolean);

function Form({ brand, done }: { brand?: Brand; done: (b: Brand) => void }) {
  const meta = useMeta();
  const me = useMe();
  const client = useQueryClient();
  const [form, setForm] = useState<BrandInput>(brand ?? BLANK);
  const [keywords, setKeywords] = useState((brand?.keywords ?? []).join(", "));
  const [tlds, setTlds] = useState((brand?.tlds ?? []).join(", "));
  const [advanced, setAdvanced] = useState(Boolean(brand?.techniques || brand?.tlds));
  const change = (part: Partial<BrandInput>) => setForm((f) => ({ ...f, ...part }));
  const save = useMutation({
    mutationFn: () => {
      const input = Object.fromEntries(Object.keys(BLANK).map((k) => [k, form[k as keyof BrandInput]]));
      return api<Brand>(brand ? `/brands/${brand.id}` : "/brands", brand ? "PUT" : "POST", {
        ...input,
        keywords: words(keywords),
        domains: form.domains.filter((d) => d.domain.trim()),
        tlds: words(tlds).length ? words(tlds) : null,
      });
    },
    onSuccess: (saved) => {
      toast.success(brand ? "Changes saved" : `${saved.name} added`);
      void client.invalidateQueries({ predicate: (q) => q.queryKey[0] !== "me" });
      done(saved);
    },
  });
  const errors = save.error instanceof ApiError ? save.error.fields : {};
  const under = (prefix: string) =>
    Object.entries(errors).find(([k]) => k === prefix || k.startsWith(`${prefix}.`))?.[1];
  const setDomain = (i: number, part: Partial<OwnedDomain>) =>
    change({ domains: form.domains.map((d, n) => (n === i ? { ...d, ...part } : d)) });
  const all = Object.keys(meta.data?.scoring.techniques ?? {});
  const chosen = form.techniques ?? all;
  return (
    <form
      className="grid gap-5"
      onSubmit={(e) => {
        e.preventDefault();
        save.mutate();
      }}
    >
      {save.error && (
        <p role="alert" className="rounded-md border border-high/50 bg-high/10 px-3 py-2 text-high-ink">
          {message(save.error)}
        </p>
      )}
      <div className="grid gap-5 sm:grid-cols-2">
        <Field label="Brand name" error={errors.name}>
          {(p) => (
            <Input
              {...p}
              required
              maxLength={120}
              value={form.name}
              onChange={(e) => change({ name: e.target.value })}
            />
          )}
        </Field>
        <Field
          label="Main domain"
          error={errors.primary_domain}
          hint={
            me.organization.is_demo
              ? "northbank.example or parcelway.example"
              : "The site customers know, such as yourbrand.com"
          }
        >
          {(p) => (
            <Input
              {...p}
              required
              maxLength={253}
              className="font-mono"
              autoCapitalize="none"
              spellCheck={false}
              value={form.primary_domain}
              onChange={(e) => change({ primary_domain: e.target.value })}
            />
          )}
        </Field>
      </div>
      <Field label="Description" error={errors.description}>
        {(p) => (
          <Textarea
            {...p}
            className="min-h-16"
            maxLength={2000}
            value={form.description}
            onChange={(e) => change({ description: e.target.value })}
          />
        )}
      </Field>

      <fieldset className="grid gap-2">
        <legend className="font-medium">Other domains you own</legend>
        <p className="text-[13px] text-ink-dim">
          These are left out of results, so your own sites are never reported.
        </p>
        {form.domains.map((d, i) => (
          <div key={i} className="flex gap-2">
            <Input
              aria-label={`Owned domain ${i + 1}`}
              className="font-mono"
              autoCapitalize="none"
              spellCheck={false}
              value={d.domain}
              aria-invalid={Boolean(errors[`domains.${i}.domain`])}
              onChange={(e) => setDomain(i, { domain: e.target.value })}
            />
            <Select
              aria-label={`Type of domain ${i + 1}`}
              className="w-44"
              value={d.kind}
              onChange={(e) => setDomain(i, { kind: e.target.value as OwnedDomain["kind"] })}
            >
              <option value="official">Official site</option>
              <option value="owned">Owned, not public</option>
            </Select>
            <Button
              variant="ghost"
              size="icon"
              className="h-9"
              aria-label={`Remove domain ${i + 1}`}
              onClick={() => change({ domains: form.domains.filter((_, n) => n !== i) })}
            >
              <X />
            </Button>
          </div>
        ))}
        {under("domains") && <p className="text-[13px] text-high-ink">{under("domains")}</p>}
        <Button
          size="sm"
          className="justify-self-start"
          onClick={() => change({ domains: [...form.domains, { domain: "", kind: "official" }] })}
        >
          <Plus aria-hidden /> Add a domain
        </Button>
      </fieldset>

      <Field
        label="Extra words to try"
        error={under("keywords") && "Use letters, digits and hyphens, 2 to 30 characters each."}
        hint="Product names or terms a scammer might add, such as rewards or refund. Login, billing and similar words are always tried."
      >
        {(p) => <Input {...p} value={keywords} onChange={(e) => setKeywords(e.target.value)} />}
      </Field>

      <div className="grid gap-4 border-t border-line pt-5">
        <Toggle
          label="Monitor this brand"
          hint="Scans again on a schedule and records every change."
          checked={form.monitoring}
          onChange={(monitoring) => change({ monitoring })}
        />
        {form.monitoring && (
          <Field label="Scan every" error={errors.interval_hours}>
            {(p) => (
              <Select
                {...p}
                className="w-44"
                value={form.interval_hours}
                onChange={(e) => change({ interval_hours: Number(e.target.value) })}
              >
                {[
                  [6, "6 hours"],
                  [12, "12 hours"],
                  [24, "Day"],
                  [72, "3 days"],
                  [168, "Week"],
                  [720, "30 days"],
                ].map(([v, label]) => (
                  <option key={v} value={v}>
                    {label}
                  </option>
                ))}
              </Select>
            )}
          </Field>
        )}
        <Toggle
          label="Search certificate logs"
          hint="Finds names no generator would guess. Can be slow."
          checked={form.use_ct}
          onChange={(use_ct) => change({ use_ct })}
        />
        <Toggle
          label="Visit suspicious pages"
          hint="Needed for page evidence. The sites will see this server's IP address."
          checked={form.fetch_pages}
          onChange={(fetch_pages) => change({ fetch_pages })}
        />
      </div>

      <div className="border-t border-line pt-4">
        <Button variant="ghost" size="sm" aria-expanded={advanced} onClick={() => setAdvanced(!advanced)}>
          {advanced ? "Hide" : "Show"} name generation settings
        </Button>
        {advanced && meta.data && (
          <div className="mt-4 grid gap-5">
            <Field
              label="Endings to try"
              error={under("tlds")}
              hint={`Leave empty for the usual ones: ${meta.data.tlds.join(", ")}`}
            >
              {(p) => <Input {...p} value={tlds} onChange={(e) => setTlds(e.target.value)} />}
            </Field>
            <fieldset>
              <legend className="mb-3 font-medium">Techniques</legend>
              <div className="grid gap-3 sm:grid-cols-2">
                {Object.entries(meta.data.scoring.techniques).map(([key, t]) => (
                  <Check
                    key={key}
                    label={key.replaceAll("-", " ")}
                    hint={t.description}
                    checked={chosen.includes(key)}
                    onChange={(on) => {
                      const next = on ? [...chosen, key] : chosen.filter((k) => k !== key);
                      change({ techniques: next.length === all.length ? null : next });
                    }}
                  />
                ))}
              </div>
              {under("techniques") && <p className="mt-2 text-[13px] text-high-ink">{under("techniques")}</p>}
            </fieldset>
          </div>
        )}
      </div>
      <Button type="submit" variant="primary" className="justify-self-end" loading={save.isPending}>
        {brand ? "Save changes" : "Add brand"}
      </Button>
    </form>
  );
}

export function BrandDialog({
  open,
  onOpenChange,
  brand,
  onSaved,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  brand?: Brand;
  onSaved?: (b: Brand) => void;
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange} wide title={brand ? `Edit ${brand.name}` : "Add a brand"}>
      <Form
        brand={brand}
        done={(saved) => {
          onOpenChange(false);
          onSaved?.(saved);
        }}
      />
    </Dialog>
  );
}
