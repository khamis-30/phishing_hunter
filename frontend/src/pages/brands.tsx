import { useQuery } from "@tanstack/react-query";
import { Plus, Radar } from "lucide-react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { BrandDialog } from "@/components/brand-form";
import { ScanBadge } from "@/components/domain";
import { Button, Empty, Loaded, PageHeader, Panel, Table, Td, Th } from "@/components/ui";
import { useStartScan } from "@/lib/actions";
import { api } from "@/lib/api";
import { ago } from "@/lib/format";
import { useCan, useTitle } from "@/lib/session";
import type { Brand } from "@/lib/types";

export default function Brands() {
  useTitle("Brands");
  const analyst = useCan("analyst");
  const navigate = useNavigate();
  const [params, setParams] = useSearchParams();
  const start = useStartScan();
  const query = useQuery({
    queryKey: ["brands"],
    queryFn: () => api<Brand[]>("/brands"),
    refetchInterval: 15_000,
  });
  const add = analyst && (
    <Button variant="primary" onClick={() => setParams({ new: "1" })}>
      <Plus aria-hidden /> Add a brand
    </Button>
  );
  return (
    <>
      <PageHeader
        title="Brands"
        description="The names you protect. Each one is scanned and monitored on its own."
        actions={query.data?.length ? add : null}
      />
      <Panel flush>
        <Loaded query={query}>
          {(brands) =>
            brands.length ? (
              <Table label="Brands">
                <thead>
                  <tr>
                    <Th>Brand</Th>
                    <Th>In use</Th>
                    <Th>High</Th>
                    <Th>Medium</Th>
                    <Th>Need investigation</Th>
                    <Th>Monitoring</Th>
                    <Th>Last scan</Th>
                    <Th>
                      <span className="sr-only">Actions</span>
                    </Th>
                  </tr>
                </thead>
                <tbody>
                  {brands.map((b) => (
                    <tr key={b.id} className="hover:bg-raised/50">
                      <Td>
                        <Link to={`/brands/${b.id}`} className="font-medium hover:text-accent">
                          {b.name}
                        </Link>
                        <div className="font-mono text-[13px] text-ink-dim">{b.primary_domain}</div>
                      </Td>
                      <Td className="tabular-nums">{b.stats.high + b.stats.medium + b.stats.low}</Td>
                      <Td className="tabular-nums">{b.stats.high}</Td>
                      <Td className="tabular-nums">{b.stats.medium}</Td>
                      <Td className="tabular-nums">{b.stats.open_cases}</Td>
                      <Td className="text-ink-dim">{b.monitoring ? `Next ${ago(b.next_scan_at)}` : "Off"}</Td>
                      <Td>
                        {b.stats.last_scan ? (
                          <Link
                            to={`/scans/${b.stats.last_scan.id}`}
                            className="flex flex-wrap gap-x-3 hover:text-accent"
                          >
                            <ScanBadge status={b.stats.last_scan.status} />
                            <span className="text-ink-dim">
                              {ago(b.stats.last_scan.finished_at ?? b.stats.last_scan.queued_at)}
                            </span>
                          </Link>
                        ) : (
                          <span className="text-ink-dim">Never</span>
                        )}
                      </Td>
                      <Td className="text-right">
                        {analyst && !b.stats.active_scan && (
                          <Button
                            size="sm"
                            disabled={start.isPending}
                            onClick={() => start.mutate(`/brands/${b.id}/scans`)}
                            aria-label={`Scan ${b.name} now`}
                          >
                            <Radar aria-hidden /> Scan
                          </Button>
                        )}
                      </Td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            ) : (
              <Empty title="No brands yet" action={add}>
                {analyst
                  ? "Add the domain you want to protect. You can scan it straight away."
                  : "An analyst or administrator can add the first one."}
              </Empty>
            )
          }
        </Loaded>
      </Panel>
      <BrandDialog
        open={analyst && params.has("new")}
        onOpenChange={(open) => !open && setParams({}, { replace: true })}
        onSaved={(b) => navigate(`/brands/${b.id}`)}
      />
    </>
  );
}
