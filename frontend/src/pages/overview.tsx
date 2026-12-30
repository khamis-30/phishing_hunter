import { useQuery } from "@tanstack/react-query";
import { FlaskConical } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate } from "react-router";
import { toast } from "sonner";
import { ActivityChart, CountBars, RiskLegend, RiskSplit } from "@/components/charts";
import { DomainName, Risk } from "@/components/domain";
import { ScanTable } from "@/components/scan-table";
import { Button, Empty, Loaded, PageHeader, Panel, Select, Skeleton, Table, Td, Th } from "@/components/ui";
import { api, enter, message } from "@/lib/api";
import { ago, CASE_LABELS, describe, plural } from "@/lib/format";
import { useCan, useMe, useTitle } from "@/lib/session";
import type { Me, Overview } from "@/lib/types";

function Figure({ value, label, to, note }: { value: number; label: string; to: string; note?: string }) {
  return (
    <Link to={to} className="group block px-5 py-4 transition-colors hover:bg-raised/50">
      <span className="block text-[13px] text-ink-dim group-hover:text-ink">{label}</span>
      <span className="mt-0.5 block text-[28px] leading-tight font-semibold tracking-tight">
        {value.toLocaleString("en")}
      </span>
      <span className="block text-[13px] text-ink-dim">{note ?? "\u00a0"}</span>
    </Link>
  );
}

function Welcome() {
  const navigate = useNavigate();
  const analyst = useCan("analyst");
  return (
    <Panel>
      <Empty
        title="Start by adding a brand"
        action={
          <>
            {analyst && (
              <Button variant="primary" asChild>
                <Link to="/brands?new=1">Add a brand</Link>
              </Button>
            )}
            <Button
              onClick={async () => {
                try {
                  enter(await api<Me>("/organizations/demo", "POST"));
                  navigate("/");
                } catch (error) {
                  toast.error(message(error));
                }
              }}
            >
              <FlaskConical aria-hidden /> Look around with demo data
            </Button>
          </>
        }
      >
        Give Phish-Hunter the domain you want to protect. It looks for names that imitate it, checks which are
        in use, and explains how risky each one is.
      </Empty>
    </Panel>
  );
}

export default function OverviewPage() {
  useTitle("Overview");
  const me = useMe();
  const [days, setDays] = useState(30);
  const query = useQuery({
    queryKey: ["overview", days],
    queryFn: () => api<Overview>(`/overview?days=${days}`),
    refetchInterval: (q) => (q.state.data?.totals.active_scans ? 3000 : 30_000),
  });
  return (
    <>
      <PageHeader title="Overview" description={me.organization.name} />
      <Loaded query={query} skeleton={<Skeleton className="h-96" />}>
        {(d) => {
          const t = d.totals;
          if (!t.brands) return <Welcome />;
          return (
            <div className="grid gap-5">
              <Panel flush>
                <div className="grid grid-cols-2 divide-line max-lg:[&>*]:border-b max-lg:[&>*]:border-line lg:grid-cols-5 lg:divide-x">
                  <Figure
                    value={t.needs_investigation}
                    label="Need investigation"
                    to="/threats?needs_attention=true"
                    note="High or medium, still open"
                  />
                  <Figure
                    value={t.active}
                    label="Lookalikes in use"
                    to="/threats"
                    note={`${t.domains.toLocaleString("en")} found in total`}
                  />
                  <Figure value={t.new_this_week} label="Found this week" to="/threats?sort=first_seen" />
                  <Figure
                    value={t.brands}
                    label="Protected brands"
                    to="/brands"
                    note={`${t.monitored} monitored`}
                  />
                  <Figure value={t.active_scans} label="Active scans" to="/scans" />
                </div>
              </Panel>

              <div className="grid gap-5 xl:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
                <Panel
                  title="Newly found domains"
                  aside={
                    <span className="flex flex-wrap items-center gap-x-5 gap-y-2">
                      <RiskLegend />
                      <Select
                        aria-label="Period"
                        className="h-8 w-32 text-[13px]"
                        value={days}
                        onChange={(e) => setDays(Number(e.target.value))}
                      >
                        <option value={7}>7 days</option>
                        <option value={30}>30 days</option>
                        <option value={90}>90 days</option>
                      </Select>
                    </span>
                  }
                >
                  <ActivityChart data={d.activity} />
                </Panel>
                <Panel title="Risk of domains in use">
                  <RiskSplit counts={t} />
                </Panel>
              </div>

              <div className="grid items-start gap-5 xl:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
                <Panel
                  flush
                  title="Latest suspicious domains"
                  aside={
                    <Link to="/threats" className="text-accent hover:text-ink">
                      All threats
                    </Link>
                  }
                >
                  {d.suspicious.length ? (
                    <Table label="Latest suspicious domains">
                      <thead>
                        <tr>
                          <Th>Domain</Th>
                          <Th>Brand</Th>
                          <Th>Risk</Th>
                          <Th>Status</Th>
                          <Th>First seen</Th>
                        </tr>
                      </thead>
                      <tbody>
                        {d.suspicious.map((r) => (
                          <tr key={r.id} className="hover:bg-raised/50">
                            <Td>
                              <Link to={`/threats/${r.id}`} className="hover:text-accent">
                                <DomainName name={r.unicode} official={r.official_domain} />
                              </Link>
                            </Td>
                            <Td className="text-ink-dim">{r.brand.name}</Td>
                            <Td>
                              <Risk score={r.score} level={r.level} />
                            </Td>
                            <Td className="text-ink-dim">{CASE_LABELS[r.status]}</Td>
                            <Td className="whitespace-nowrap text-ink-dim">{ago(r.first_seen)}</Td>
                          </tr>
                        ))}
                      </tbody>
                    </Table>
                  ) : (
                    <Empty title={t.domains ? "Nothing above low risk" : "No results yet"}>
                      {t.domains
                        ? `${plural(t.active, "lookalike")} in use, all low risk. Monitoring will show it here if one changes.`
                        : "Run a scan of one of your brands to see what is out there."}
                    </Empty>
                  )}
                </Panel>
                <Panel title="How the names imitate you">
                  {d.techniques.length ? (
                    <CountBars rows={d.techniques.map((x) => ({ label: x.technique, count: x.count }))} />
                  ) : (
                    <p className="text-ink-dim">Appears after the first scan.</p>
                  )}
                </Panel>
              </div>

              <div className="grid items-start gap-5 xl:grid-cols-2">
                <Panel
                  flush
                  title="Recent scans"
                  aside={
                    <Link to="/scans" className="text-accent hover:text-ink">
                      All scans
                    </Link>
                  }
                >
                  {d.scans.length ? (
                    <ScanTable scans={d.scans} compact />
                  ) : (
                    <Empty
                      title="No scans yet"
                      action={
                        <Button asChild>
                          <Link to="/brands">Go to brands</Link>
                        </Button>
                      }
                    />
                  )}
                </Panel>
                <Panel title="Recent activity" flush>
                  {d.events.length ? (
                    <ol>
                      {d.events.slice(0, 5).map((e) => (
                        <li key={e.id} className="border-b border-line px-5 py-3 last:border-0">
                          <div className="flex justify-between gap-4">
                            <Link to={`/threats/${e.domain.id}`} className="min-w-0 hover:text-accent">
                              <DomainName name={e.domain.name} />
                            </Link>
                            <span className="shrink-0 text-[13px] text-ink-dim">{ago(e.at)}</span>
                          </div>
                          <p className="text-ink-dim">
                            {describe(e)}
                            {e.user && `, by ${e.user}`}
                          </p>
                        </li>
                      ))}
                    </ol>
                  ) : (
                    <Empty title="Nothing has changed yet">
                      Changes between scans and work on cases show up here.
                    </Empty>
                  )}
                </Panel>
              </div>
            </div>
          );
        }}
      </Loaded>
    </>
  );
}
