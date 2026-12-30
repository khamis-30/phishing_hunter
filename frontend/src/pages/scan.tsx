import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Ban, Check, Circle, Download, GitCompareArrows, Loader2, RotateCw } from "lucide-react";
import { useEffect, useRef } from "react";
import { Link, useParams } from "react-router";
import { DomainName, isActive, Risk, ScanBadge } from "@/components/domain";
import { progressOf, ProgressBar } from "@/components/scan-table";
import { Button, cn, Confirm, Empty, Loaded, PageHeader, Panel, Table, Td, Th } from "@/components/ui";
import { useCancelScan, useStartScan } from "@/lib/actions";
import { api } from "@/lib/api";
import { ago, dateTime, plural, sentence, span } from "@/lib/format";
import { useCan, useTitle } from "@/lib/session";
import type { Page, Scan, ScanFinding, Stage } from "@/lib/types";

const seconds = (s: Stage) =>
  s.started_at && s.finished_at
    ? (new Date(s.finished_at).getTime() - new Date(s.started_at).getTime()) / 1000
    : null;

function Stages({ scan }: { scan: Scan }) {
  const running = scan.status === "running" || scan.status === "cancelling";
  return (
    <ol className="grid gap-1">
      {scan.stages.map((s) => {
        const current = running && s.key === scan.stage && !s.finished_at;
        const took = seconds(s);
        const skipped = s.total === 0;
        return (
          <li
            key={s.key}
            aria-current={current ? "step" : undefined}
            className={cn("flex items-center gap-3 rounded-md px-3 py-2", current && "bg-raised")}
          >
            {current ? (
              <Loader2 className="size-4 animate-spin text-accent" aria-hidden />
            ) : s.finished_at ? (
              <Check className="size-4 text-low-ink" aria-label="Done" />
            ) : (
              <Circle className="size-4 text-line-strong" aria-hidden />
            )}
            <span className={cn("flex-1", !s.started_at && "text-ink-dim")}>{s.label}</span>
            <span className="text-[13px] text-ink-dim tabular-nums">
              {skipped && s.started_at
                ? "Nothing to do"
                : s.total && s.total > 1
                  ? `${s.done} of ${s.total}`
                  : ""}
            </span>
            <span className="w-20 text-right text-[13px] text-ink-dim tabular-nums">
              {took === null ? "" : took < 1 ? "under 1 s" : took < 60 ? `${took.toFixed(0)} s` : span(took)}
            </span>
          </li>
        );
      })}
    </ol>
  );
}

function Findings({ scan }: { scan: Scan }) {
  const query = useQuery({
    queryKey: ["findings", scan.id],
    queryFn: () => api<ScanFinding[]>(`/scans/${scan.id}/findings`),
    staleTime: Infinity,
  });
  return (
    <Panel title="Domains this scan found" aside="As they were at the time" flush>
      <Loaded query={query}>
        {(rows) =>
          rows.length ? (
            <Table label="Findings">
              <thead>
                <tr>
                  <Th>Domain</Th>
                  <Th>Risk</Th>
                  <Th>Technique</Th>
                  <Th>Registered</Th>
                  <Th>Page title</Th>
                </tr>
              </thead>
              <tbody>
                {rows.map((f) => (
                  <tr key={f.domain} className="hover:bg-raised/50">
                    <Td>
                      <Link
                        to={`/threats?state=any&brand_id=${scan.brand.id}&q=${encodeURIComponent(f.domain)}`}
                        className="hover:text-accent"
                      >
                        <DomainName name={f.displayed_as} official={scan.brand.primary_domain} />
                      </Link>
                      {f.new && (
                        <span className="ml-2 rounded bg-accent-strong/40 px-1.5 text-[13px]">New</span>
                      )}
                    </Td>
                    <Td>
                      <Risk score={f.score} level={f.level} />
                    </Td>
                    <Td className="text-ink-dim">{sentence(f.technique)}</Td>
                    <Td className="whitespace-nowrap text-ink-dim">
                      {f.registered_days_ago === null
                        ? "Unknown"
                        : `${plural(f.registered_days_ago, "day")} ago`}
                    </Td>
                    <Td className="max-w-64 truncate text-ink-dim">{f.page_title ?? "No page read"}</Td>
                  </tr>
                ))}
              </tbody>
            </Table>
          ) : (
            <Empty title="No lookalikes in use">None of the names this scan checked is in use.</Empty>
          )
        }
      </Loaded>
    </Panel>
  );
}

function Detail({ scan }: { scan: Scan }) {
  useTitle(`Scan of ${scan.brand.name}`);
  const analyst = useCan("analyst");
  const cancel = useCancelScan();
  const start = useStartScan();
  const client = useQueryClient();
  const active = isActive(scan.status);
  const wasActive = useRef(active);
  useEffect(() => {
    // Everything else on screen was counted before this scan finished.
    if (wasActive.current && !active)
      void client.invalidateQueries({ predicate: (q) => q.queryKey[0] !== "scan" });
    wasActive.current = active;
  }, [active, client]);
  const done = scan.status === "completed" || scan.status === "partial";
  const others = useQuery({
    queryKey: ["scans", "of", scan.brand.id],
    queryFn: () => api<Page<Scan>>(`/scans?brand_id=${scan.brand.id}&status=finished&size=50`),
    enabled: done,
  });
  const choices = others.data?.items.filter((s) => s.id !== scan.id) ?? [];
  return (
    <>
      <PageHeader
        back={{ to: "/scans", label: "Scans" }}
        title={`Scan of ${scan.brand.name}`}
        description={
          <span className="flex flex-wrap items-center gap-x-4 gap-y-1">
            <ScanBadge status={scan.status} />
            <Link to={`/brands/${scan.brand.id}`} className="font-mono text-accent hover:text-ink">
              {scan.brand.primary_domain}
            </Link>
            <span>
              {scan.trigger === "scheduled"
                ? "Started by monitoring"
                : `Started by ${scan.requested_by ?? "a former member"}`}
              , {dateTime(scan.queued_at)}
            </span>
          </span>
        }
        actions={
          <>
            {active && analyst && scan.status !== "cancelling" && (
              <Confirm
                title="Cancel this scan?"
                body="What it has found so far is thrown away. Earlier results stay as they are."
                action="Cancel scan"
                onConfirm={() => cancel.mutate(scan.id)}
                trigger={
                  <Button>
                    <Ban aria-hidden /> Cancel scan
                  </Button>
                }
              />
            )}
            {["failed", "cancelled", "partial"].includes(scan.status) && analyst && (
              <Button loading={start.isPending} onClick={() => start.mutate(`/scans/${scan.id}/retry`)}>
                <RotateCw aria-hidden /> Run again
              </Button>
            )}
            {done && scan.previous_scan_id && (
              <Button asChild>
                <Link to={`/scans/${scan.id}/compare/${scan.previous_scan_id}`}>
                  <GitCompareArrows aria-hidden /> Compare with previous
                </Link>
              </Button>
            )}
            {done &&
              (["pdf", "html", "json"] as const).map((f) => (
                <Button key={f} variant={f === "pdf" ? "primary" : "secondary"} asChild>
                  <a href={`/api/scans/${scan.id}/report.${f}`} download>
                    <Download aria-hidden /> {f.toUpperCase()}
                  </a>
                </Button>
              ))}
          </>
        }
      />
      <div className="grid gap-5">
        {scan.error && (
          <div role="alert" className="rounded-card border border-high/50 bg-high/10 px-5 py-3">
            <b className="font-semibold">This scan failed.</b> {sentence(scan.error)}
          </div>
        )}
        {done && (
          <Panel flush>
            <dl className="grid grid-cols-2 divide-line sm:grid-cols-4 lg:grid-cols-7 lg:divide-x">
              {(
                [
                  ["Names checked", scan.counts.names_checked],
                  ["In use", scan.counts.live],
                  ["High risk", scan.counts.high],
                  ["Medium risk", scan.counts.medium],
                  ["New", scan.counts.new],
                  ["Changed", scan.counts.changed],
                  ["Gone", scan.counts.inactive],
                ] as const
              ).map(([label, n]) => (
                <div key={label} className="flex flex-col-reverse justify-end px-5 py-3.5">
                  <dt className="text-[13px] text-ink-dim">{label}</dt>
                  <dd className="text-2xl font-semibold tracking-tight">{(n ?? 0).toLocaleString("en")}</dd>
                </div>
              ))}
            </dl>
          </Panel>
        )}
        <div className="grid items-start gap-5 xl:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
          <Panel
            title="Stages"
            aside={
              scan.status === "queued"
                ? "Waiting for a free worker"
                : scan.finished_at
                  ? `Finished ${ago(scan.finished_at)}`
                  : `${progressOf(scan)}%`
            }
          >
            {active && (
              <div className="mb-4">
                <ProgressBar value={progressOf(scan)} label="Scan progress" />
              </div>
            )}
            <Stages scan={scan} />
            {scan.attempts > 1 && (
              <p className="mt-3 text-[13px] text-ink-dim">
                Attempt {scan.attempts}. An earlier worker stopped before it finished.
              </p>
            )}
          </Panel>
          <Panel title="Source availability" flush={done}>
            {done ? (
              <>
                <Table label="Sources">
                  <thead>
                    <tr>
                      <Th>Source</Th>
                      <Th>Status</Th>
                      <Th>Requests</Th>
                    </tr>
                  </thead>
                  <tbody>
                    {scan.sources.map((s) => (
                      <tr key={s.name}>
                        <Td>
                          {s.label}
                          {(s.skipped || s.last_error) && (
                            <div className="text-[13px] break-words text-ink-dim">
                              {sentence(s.skipped || s.last_error)}
                            </div>
                          )}
                        </Td>
                        <Td
                          className={cn(
                            s.status === "unavailable" && "text-high-ink",
                            s.status === "partial" && "text-medium-ink",
                          )}
                        >
                          {sentence(s.status)}
                        </Td>
                        <Td className="whitespace-nowrap text-ink-dim tabular-nums">
                          {s.requests}
                          {s.failures > 0 && `, ${s.failures} failed`}
                          {s.cached > 0 && `, ${s.cached} from cache`}
                        </Td>
                      </tr>
                    ))}
                  </tbody>
                </Table>
                {scan.warnings.length > 0 && (
                  <ul className="grid gap-2 p-5">
                    {scan.warnings.map((w) => (
                      <li key={w} className="break-words text-medium-ink">
                        {w}
                      </li>
                    ))}
                  </ul>
                )}
              </>
            ) : (
              <p className="text-ink-dim">
                Shown when the scan finishes, so you can tell “nothing found” from “could not look”.
              </p>
            )}
          </Panel>
        </div>
        {done && <Findings scan={scan} />}
        {done && choices.length > 0 && (
          <Panel title="Compare with another scan">
            <ul className="flex flex-wrap gap-2">
              {choices.slice(0, 12).map((s) => (
                <li key={s.id}>
                  <Button size="sm" asChild>
                    <Link to={`/scans/${scan.id}/compare/${s.id}`}>{dateTime(s.finished_at)}</Link>
                  </Button>
                </li>
              ))}
            </ul>
          </Panel>
        )}
      </div>
    </>
  );
}

export default function ScanPage() {
  const { id } = useParams();
  const query = useQuery({
    queryKey: ["scan", id],
    queryFn: () => api<Scan>(`/scans/${id}`),
    refetchInterval: (q) => (q.state.data && isActive(q.state.data.status) ? 1000 : false),
  });
  return <Loaded query={query}>{(scan) => <Detail key={scan.id} scan={scan} />}</Loaded>;
}
