import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { ArrowDown, ArrowUp, Download, Search, X } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { CaseBadge, DomainName, Risk } from "@/components/domain";
import {
  Button,
  Check,
  cn,
  Empty,
  Input,
  Loaded,
  PageHeader,
  Pager,
  Panel,
  Select,
  Table,
  Td,
  Th,
} from "@/components/ui";
import { api } from "@/lib/api";
import { ago, CASE_LABELS, date, DNS_LABELS, SOURCE_LABELS } from "@/lib/format";
import { useTitle } from "@/lib/session";
import type { Brand, DomainRow, Page } from "@/lib/types";

const COLUMNS: [key: string, label: string][] = [
  ["domain", "Domain"],
  ["brand", "Brand"],
  ["score", "Risk"],
  ["status", "Status"],
  ["source", "Found by"],
  ["registered", "Registered"],
  ["certificate", "Certificate"],
  ["", "DNS"],
  ["first_seen", "First seen"],
  ["last_seen", "Last seen"],
];
const FILTERS = [
  "q",
  "brand_id",
  "level",
  "source",
  "status",
  "state",
  "needs_attention",
  "assigned_to_me",
  "seen_from",
  "seen_to",
];

export default function Threats() {
  useTitle("Threats");
  const [params, setParams] = useSearchParams();
  const get = (k: string) => params.get(k) ?? "";
  const set = (changes: Record<string, string>) =>
    setParams(
      (old) => {
        const next = new URLSearchParams(old);
        next.delete("page");
        for (const [k, v] of Object.entries(changes)) {
          if (v) next.set(k, v);
          else next.delete(k);
        }
        return next;
      },
      { replace: true },
    );
  const [text, setText] = useState(get("q"));
  useEffect(() => {
    if (text === (params.get("q") ?? "")) return;
    const timer = setTimeout(() => set({ q: text }), 300);
    return () => clearTimeout(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [text]);

  const sort = get("sort") || "score";
  const order = get("order") || (sort === "domain" || sort === "brand" ? "asc" : "desc");
  const page = Number(get("page")) || 1;
  const brands = useQuery({ queryKey: ["brands"], queryFn: () => api<Brand[]>("/brands") });
  const filters = new URLSearchParams([...params].filter(([k, v]) => FILTERS.includes(k) && v));
  const search = new URLSearchParams([...filters, ["sort", sort], ["order", order]]);
  const query = useQuery({
    queryKey: ["domains", search.toString(), page],
    queryFn: () => api<Page<DomainRow>>(`/domains?${search}&page=${page}&size=25`),
    placeholderData: keepPreviousData,
  });
  const filtered = filters.size > 0;
  const clear = () => {
    setText("");
    setParams({}, { replace: true });
  };

  return (
    <>
      <PageHeader
        title="Threats"
        description="Domains in use that resemble your brands. A resemblance is a reason to look, not proof of abuse."
        actions={
          <Button asChild>
            <a href={`/api/domains.csv?${search}`} download>
              <Download aria-hidden /> Export CSV
            </a>
          </Button>
        }
      />
      <Panel flush>
        <div className="grid gap-3 border-b border-line p-4 sm:grid-cols-2 lg:grid-cols-[minmax(200px,2fr)_repeat(5,minmax(120px,1fr))]">
          <div className="relative">
            <Search
              className="pointer-events-none absolute top-2.5 left-3 size-4 text-ink-faint"
              aria-hidden
            />
            <Input
              type="search"
              aria-label="Search domains"
              placeholder="Search domains"
              className="pl-9"
              value={text}
              onChange={(e) => setText(e.target.value)}
            />
          </div>
          <Select
            aria-label="Brand"
            value={get("brand_id")}
            onChange={(e) => set({ brand_id: e.target.value })}
          >
            <option value="">All brands</option>
            {brands.data?.map((b) => (
              <option key={b.id} value={b.id}>
                {b.name}
              </option>
            ))}
          </Select>
          <Select
            aria-label="Risk level"
            value={get("level")}
            onChange={(e) => set({ level: e.target.value })}
          >
            <option value="">All risk levels</option>
            <option value="high">High risk</option>
            <option value="medium">Medium risk</option>
            <option value="low">Low risk</option>
          </Select>
          <Select aria-label="Status" value={get("status")} onChange={(e) => set({ status: e.target.value })}>
            <option value="">Any status</option>
            {Object.entries(CASE_LABELS).map(([k, v]) => (
              <option key={k} value={k}>
                {v}
              </option>
            ))}
          </Select>
          <Select
            aria-label="Found by"
            value={get("source")}
            onChange={(e) => set({ source: e.target.value })}
          >
            <option value="">Any source</option>
            {["generated", "certificate log"].map((k) => (
              <option key={k} value={k}>
                {SOURCE_LABELS[k]}
              </option>
            ))}
          </Select>
          <Select aria-label="Activity" value={get("state")} onChange={(e) => set({ state: e.target.value })}>
            <option value="">In use now</option>
            <option value="inactive">No longer in use</option>
            <option value="any">Both</option>
          </Select>
          <div className="flex flex-wrap items-center gap-x-6 gap-y-3 sm:col-span-full">
            <Check
              label="Needs investigation"
              checked={get("needs_attention") === "true"}
              onChange={(on) => set({ needs_attention: on ? "true" : "" })}
            />
            <Check
              label="Assigned to me"
              checked={get("assigned_to_me") === "true"}
              onChange={(on) => set({ assigned_to_me: on ? "true" : "" })}
            />
            <label className="flex items-center gap-2">
              First seen from
              <Input
                type="date"
                className="h-8 w-38"
                value={get("seen_from")}
                max={get("seen_to")}
                onChange={(e) => set({ seen_from: e.target.value })}
              />
            </label>
            <label className="flex items-center gap-2">
              to
              <Input
                type="date"
                className="h-8 w-38"
                value={get("seen_to")}
                min={get("seen_from")}
                onChange={(e) => set({ seen_to: e.target.value })}
              />
            </label>
            {filtered && (
              <Button variant="ghost" size="sm" onClick={clear}>
                <X aria-hidden /> Clear filters
              </Button>
            )}
          </div>
        </div>
        <Loaded query={query}>
          {(data) =>
            data.items.length === 0 ? (
              filtered ? (
                <Empty
                  title="No domains match these filters"
                  action={<Button onClick={clear}>Clear filters</Button>}
                />
              ) : (
                <Empty
                  title="No lookalikes found yet"
                  action={
                    <Button asChild>
                      <Link to="/brands">Go to brands</Link>
                    </Button>
                  }
                >
                  Scan a brand and the lookalike domains that are in use will be listed here.
                </Empty>
              )
            ) : (
              <div className={cn(query.isPlaceholderData && "opacity-60")}>
                <Table label="Threats">
                  <thead>
                    <tr>
                      {COLUMNS.map(([key, label]) => (
                        <Th
                          key={label}
                          aria-sort={
                            key && sort === key ? (order === "asc" ? "ascending" : "descending") : undefined
                          }
                        >
                          {key ? (
                            <button
                              type="button"
                              className={cn(
                                "inline-flex items-center gap-1 hover:text-ink",
                                sort === key && "text-ink",
                              )}
                              onClick={() =>
                                set({
                                  sort: key,
                                  order: sort === key ? (order === "asc" ? "desc" : "asc") : "",
                                })
                              }
                            >
                              {label}
                              {sort === key &&
                                (order === "asc" ? (
                                  <ArrowUp className="size-3.5" aria-hidden />
                                ) : (
                                  <ArrowDown className="size-3.5" aria-hidden />
                                ))}
                            </button>
                          ) : (
                            label
                          )}
                        </Th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {data.items.map((r) => (
                      <tr key={r.id} className="hover:bg-raised/50">
                        <Td className="min-w-64">
                          <Link to={`/threats/${r.id}`} className="hover:text-accent">
                            <DomainName name={r.unicode} official={r.official_domain} />
                          </Link>
                          {r.unicode !== r.domain && (
                            <div className="font-mono text-[13px] wrap-break-word text-ink-dim">
                              {r.domain}
                            </div>
                          )}
                        </Td>
                        <Td className="text-ink-dim">{r.brand.name}</Td>
                        <Td>
                          <Risk score={r.score} level={r.level} />
                        </Td>
                        <Td>
                          <CaseBadge status={r.status} />
                        </Td>
                        <Td className="whitespace-nowrap text-ink-dim">
                          {SOURCE_LABELS[r.source] ?? r.source}
                        </Td>
                        <Td className="whitespace-nowrap text-ink-dim">{date(r.registered_at)}</Td>
                        <Td className="whitespace-nowrap text-ink-dim">{ago(r.certificate_at)}</Td>
                        <Td className="whitespace-nowrap text-ink-dim">
                          {DNS_LABELS[r.dns_status] ?? r.dns_status}
                        </Td>
                        <Td className="whitespace-nowrap text-ink-dim">{date(r.first_seen)}</Td>
                        <Td className="whitespace-nowrap text-ink-dim">{ago(r.last_seen)}</Td>
                      </tr>
                    ))}
                  </tbody>
                </Table>
                <Pager
                  page={data.page}
                  size={data.size}
                  total={data.total}
                  onPage={(p) =>
                    setParams((old) => {
                      const next = new URLSearchParams(old);
                      next.set("page", String(p));
                      return next;
                    })
                  }
                />
              </div>
            )
          }
        </Loaded>
      </Panel>
    </>
  );
}
