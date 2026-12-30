import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useParams } from "react-router";
import { DomainName } from "@/components/domain";
import { Button, cn, Empty, Loaded, PageHeader, Panel, Table, Td, Th } from "@/components/ui";
import { api } from "@/lib/api";
import { dateTime, defang, describe, plural } from "@/lib/format";
import { useTitle } from "@/lib/session";
import type { Comparison } from "@/lib/types";

export default function Compare() {
  useTitle("Compare scans");
  const { id, other } = useParams();
  const [kind, setKind] = useState("");
  const query = useQuery({
    queryKey: ["compare", id, other],
    queryFn: () => api<Comparison>(`/scans/${id}/compare?other=${other}`),
  });
  return (
    <>
      <PageHeader back={{ to: `/scans/${id}`, label: "Scan" }} title="What changed between two scans" />
      <Loaded query={query}>
        {(d) => {
          const rows = d.changes.filter((c) => !kind || c.change === kind);
          return (
            <div className="grid gap-5">
              <Panel flush>
                <Table label="The two scans">
                  <thead>
                    <tr>
                      <Th>Scan</Th>
                      <Th>In use</Th>
                      <Th>High</Th>
                      <Th>Medium</Th>
                      <Th>Low</Th>
                    </tr>
                  </thead>
                  <tbody>
                    {[d.older, d.newer].map((s, i) => (
                      <tr key={s.id}>
                        <Td>
                          <Link to={`/scans/${s.id}`} className="hover:text-accent">
                            <span className="text-ink-dim">{i ? "Newer" : "Older"}:</span>{" "}
                            {dateTime(s.finished_at)}
                          </Link>
                        </Td>
                        {(["live", "high", "medium", "low"] as const).map((k) => (
                          <Td key={k} className="tabular-nums">
                            {s.counts[k]}
                          </Td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </Table>
              </Panel>
              <Panel
                title={plural(d.changes.length, "change")}
                aside={`${plural(d.unchanged, "domain")} stayed the same`}
                flush
              >
                {d.changes.length === 0 ? (
                  <Empty title="Nothing changed">Both scans saw the same domains in the same state.</Empty>
                ) : (
                  <>
                    <div
                      className="flex flex-wrap gap-2 border-b border-line p-4"
                      role="group"
                      aria-label="Kind of change"
                    >
                      <Button
                        size="sm"
                        aria-pressed={!kind}
                        className={cn(!kind && "border-accent bg-line")}
                        onClick={() => setKind("")}
                      >
                        All
                      </Button>
                      {Object.entries(d.labels)
                        .filter(([k]) => d.counts[k])
                        .map(([k, label]) => (
                          <Button
                            key={k}
                            size="sm"
                            aria-pressed={kind === k}
                            className={cn(kind === k && "border-accent bg-line")}
                            onClick={() => setKind(k)}
                          >
                            {label} <span className="text-ink-dim tabular-nums">{d.counts[k]}</span>
                          </Button>
                        ))}
                    </div>
                    <Table label="Changes">
                      <thead>
                        <tr>
                          <Th>Domain</Th>
                          <Th>Change</Th>
                          <Th>Detail</Th>
                        </tr>
                      </thead>
                      <tbody>
                        {rows.map((c, i) => (
                          <tr key={i}>
                            <Td className="align-top">
                              <Link
                                to={`/threats?state=any&q=${encodeURIComponent(c.domain)}`}
                                className="hover:text-accent"
                              >
                                <DomainName name={c.domain} />
                              </Link>
                            </Td>
                            <Td className="align-top whitespace-nowrap">{d.labels[c.change]}</Td>
                            <Td className="align-top break-words text-ink-dim">
                              {describe({ kind: c.change, before: c.before, after: c.after })}
                            </Td>
                          </tr>
                        ))}
                      </tbody>
                    </Table>
                  </>
                )}
              </Panel>
              {d.unknown.length > 0 && (
                <Panel title="Could not be compared">
                  <p className="text-ink-dim">
                    The newer scan got no answer for {plural(d.unknown.length, "domain")}, so nothing is
                    claimed about {d.unknown.length === 1 ? "it" : "them"}: {d.unknown.map(defang).join(", ")}
                    .
                  </p>
                </Panel>
              )}
            </div>
          );
        }}
      </Loaded>
    </>
  );
}
