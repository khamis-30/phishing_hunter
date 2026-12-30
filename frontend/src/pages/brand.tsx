import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Pencil, Radar, Trash2 } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { toast } from "sonner";
import { BrandDialog } from "@/components/brand-form";
import { RiskSplit } from "@/components/charts";
import { CaseBadge, DomainName, Risk } from "@/components/domain";
import { ScanTable } from "@/components/scan-table";
import { Button, Confirm, Empty, Loaded, PageHeader, Panel, Table, Td, Th } from "@/components/ui";
import { useStartScan } from "@/lib/actions";
import { api, message } from "@/lib/api";
import { ago, plural, span } from "@/lib/format";
import { useCan, useTitle } from "@/lib/session";
import type { Brand, DomainRow, Page, Scan } from "@/lib/types";

function Detail({ brand }: { brand: Brand }) {
  useTitle(brand.name);
  const analyst = useCan("analyst");
  const navigate = useNavigate();
  const client = useQueryClient();
  const [editing, setEditing] = useState(false);
  const start = useStartScan();
  const remove = useMutation({
    mutationFn: () => api(`/brands/${brand.id}`, "DELETE"),
    onSuccess: () => {
      toast.success(`${brand.name} removed`);
      navigate("/brands");
      client.removeQueries({ queryKey: ["brand", brand.id] });
      void client.invalidateQueries({ predicate: (q) => q.queryKey[0] !== "me" });
    },
    onError: (error) => toast.error(message(error)),
  });
  const threats = useQuery({
    queryKey: ["domains", "brand", brand.id],
    queryFn: () => api<Page<DomainRow>>(`/domains?brand_id=${brand.id}&size=10`),
  });
  const scans = useQuery({
    queryKey: ["scans", "brand", brand.id],
    queryFn: () => api<Page<Scan>>(`/scans?brand_id=${brand.id}&size=5`),
    refetchInterval: brand.stats.active_scan ? 2000 : false,
  });
  const total = brand.stats.high + brand.stats.medium + brand.stats.low;
  return (
    <>
      <PageHeader
        back={{ to: "/brands", label: "Brands" }}
        title={brand.name}
        description={
          <>
            <span className="font-mono">{brand.primary_domain}</span>
            {brand.description && <p className="mt-1 max-w-2xl">{brand.description}</p>}
          </>
        }
        actions={
          analyst && (
            <>
              <Confirm
                title={`Remove ${brand.name}?`}
                body="Its findings, notes, scans and reports are deleted for everyone. This cannot be undone."
                action="Remove brand"
                onConfirm={() => remove.mutate()}
                trigger={
                  <Button loading={remove.isPending}>
                    <Trash2 aria-hidden /> Remove
                  </Button>
                }
              />
              <Button onClick={() => setEditing(true)}>
                <Pencil aria-hidden /> Edit
              </Button>
              {brand.stats.active_scan ? (
                <Button variant="primary" asChild>
                  <Link to={`/scans/${brand.stats.active_scan}`}>Watch the scan</Link>
                </Button>
              ) : (
                <Button
                  variant="primary"
                  loading={start.isPending}
                  onClick={() => start.mutate(`/brands/${brand.id}/scans`)}
                >
                  <Radar aria-hidden /> Scan now
                </Button>
              )}
            </>
          )
        }
      />
      <div className="grid items-start gap-5 xl:grid-cols-[minmax(0,1fr)_340px]">
        <div className="grid min-w-0 gap-5">
          <Panel
            title="Highest risk"
            flush
            aside={
              total > 0 && (
                <Link to={`/threats?brand_id=${brand.id}`} className="text-accent hover:text-ink">
                  All {total}
                </Link>
              )
            }
          >
            <Loaded query={threats}>
              {(d) =>
                d.items.length ? (
                  <Table label="Highest risk domains">
                    <thead>
                      <tr>
                        <Th>Domain</Th>
                        <Th>Risk</Th>
                        <Th>Status</Th>
                        <Th>First seen</Th>
                      </tr>
                    </thead>
                    <tbody>
                      {d.items.map((r) => (
                        <tr key={r.id} className="hover:bg-raised/50">
                          <Td>
                            <Link to={`/threats/${r.id}`} className="hover:text-accent">
                              <DomainName name={r.unicode} official={r.official_domain} />
                            </Link>
                          </Td>
                          <Td>
                            <Risk score={r.score} level={r.level} />
                          </Td>
                          <Td>
                            <CaseBadge status={r.status} />
                          </Td>
                          <Td className="whitespace-nowrap text-ink-dim">{ago(r.first_seen)}</Td>
                        </tr>
                      ))}
                    </tbody>
                  </Table>
                ) : brand.stats.last_scan?.finished_at ? (
                  <Empty title="No lookalikes in use">
                    The last scan found nothing. Turn on monitoring to hear about new ones.
                  </Empty>
                ) : (
                  <Empty title="Not scanned yet">
                    Start a scan to see which lookalikes of {brand.primary_domain} are in use.
                  </Empty>
                )
              }
            </Loaded>
          </Panel>
          <Panel
            title="Scans"
            flush
            aside={
              <Link to={`/scans?brand_id=${brand.id}`} className="text-accent hover:text-ink">
                All scans
              </Link>
            }
          >
            <Loaded query={scans}>
              {(d) =>
                d.items.length ? <ScanTable scans={d.items} compact /> : <Empty title="No scans yet" />
              }
            </Loaded>
          </Panel>
        </div>
        <div className="grid min-w-0 gap-5">
          <Panel title="Risk of domains in use">
            <RiskSplit counts={brand.stats} />
          </Panel>
          <Panel title="Monitoring">
            {brand.monitoring ? (
              <p>
                Scans every {span(brand.interval_hours * 3600)}. Next scan {ago(brand.next_scan_at)}.
              </p>
            ) : (
              <p className="text-ink-dim">
                Off. Turn it on under Edit to scan on a schedule and record changes.
              </p>
            )}
            <ul className="mt-3 grid gap-1 text-ink-dim">
              <li>Certificate logs: {brand.use_ct ? "searched" : "skipped"}</li>
              <li>Suspicious pages: {brand.fetch_pages ? "visited" : "not visited"}</li>
              <li>
                Techniques: {brand.techniques ? plural(brand.techniques.length, "chosen", "chosen") : "all"}
              </li>
              {brand.keywords.length > 0 && <li>Extra words: {brand.keywords.join(", ")}</li>}
            </ul>
          </Panel>
          <Panel title="Domains you own">
            {brand.domains.length ? (
              <ul className="grid gap-1.5">
                {brand.domains.map((d) => (
                  <li key={d.domain} className="flex justify-between gap-3">
                    <span className="font-mono wrap-break-word">{d.domain}</span>
                    <span className="text-ink-dim">{d.kind === "official" ? "Official" : "Owned"}</span>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-ink-dim">
                Only {brand.primary_domain} so far. Add the others so they are not reported.
              </p>
            )}
          </Panel>
        </div>
      </div>
      <BrandDialog open={editing} onOpenChange={setEditing} brand={brand} />
    </>
  );
}

export default function BrandPage() {
  const { id } = useParams();
  const query = useQuery({
    queryKey: ["brand", id],
    queryFn: () => api<Brand>(`/brands/${id}`),
    refetchInterval: (q) => (q.state.data?.stats.active_scan ? 3000 : false),
  });
  return <Loaded query={query}>{(brand) => <Detail brand={brand} />}</Loaded>;
}
