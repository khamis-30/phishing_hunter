import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Copy, Eye, Minus, Trash2 } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Link, useParams, useSearchParams } from "react-router";
import { toast } from "sonner";
import { ScoreHistory } from "@/components/charts";
import { Confidence, DomainName, Risk } from "@/components/domain";
import {
  Button,
  cn,
  Confirm,
  Field,
  Hint,
  Loaded,
  PageHeader,
  Panel,
  Select,
  Table,
  Td,
  Textarea,
  Th,
} from "@/components/ui";
import { api, message } from "@/lib/api";
import {
  ago,
  CASE_LABELS,
  date,
  dateTime,
  defang,
  describe,
  DNS_LABELS,
  plural,
  sentence,
  SOURCE_LABELS,
} from "@/lib/format";
import { useCan, useMembers, useMe, useTitle } from "@/lib/session";
import type { Contribution, DomainCase, Observation } from "@/lib/types";

function Facts({ rows }: { rows: [label: string, value: ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[fit-content(150px)_minmax(0,1fr)] gap-x-5 gap-y-2.5">
      {rows.map(([label, value]) => (
        <div key={label} className="contents">
          <dt className="text-ink-dim">{label}</dt>
          <dd className="min-w-0 break-words">{value}</dd>
        </div>
      ))}
    </dl>
  );
}
const Mono = ({ children }: { children: ReactNode }) => (
  <span className="font-mono text-[13px] wrap-break-word">{children}</span>
);
const Names = ({ values }: { values: string[] }) =>
  values.length ? (
    <ul className="grid gap-0.5">
      {values.map((v) => (
        <li key={v}>
          <Mono>{/^[\d.]+$|:/.test(v) ? v : defang(v)}</Mono>
        </li>
      ))}
    </ul>
  ) : (
    <span className="text-ink-dim">None</span>
  );

function Lines({ title, note, items }: { title: string; note: string; items: Contribution[] }) {
  if (!items.length) return null;
  return (
    <div>
      <h3 className="font-semibold">{title}</h3>
      <p className="text-[13px] text-ink-dim">{note}</p>
      <ul className="mt-2">
        {items.map((c) => (
          <li key={c.key} className="grid grid-cols-[44px_minmax(0,1fr)] gap-3 border-t border-line py-2.5">
            <b className={cn("text-right font-semibold tabular-nums", c.points <= 0 && "text-ink-dim")}>
              {c.points > 0 ? `+${c.points}` : c.points}
            </b>
            <div>
              <div className="flex flex-wrap justify-between gap-x-4">
                <span className="font-medium">{sentence(c.label)}</span>
                <span className="text-[13px] text-ink-dim">{c.category_label}</span>
              </div>
              <p className="text-ink-dim">{c.explanation}</p>
            </div>
          </li>
        ))}
      </ul>
    </div>
  );
}

function RiskPanel({ o }: { o: Observation }) {
  const { risk } = o;
  const missing = risk.checks.filter((c) => !c.done);
  return (
    <Panel title="Why this score" aside={`Scoring rules ${risk.scoring_version}`}>
      <div className="flex flex-wrap items-center gap-x-10 gap-y-4">
        <div>
          <span className="text-[44px] leading-none font-semibold tracking-tight">{risk.score}</span>
          <span className="ml-1 text-ink-dim">/ 100</span>
        </div>
        <Facts
          rows={[
            ["Classification", <Risk key="r" score={risk.score} level={risk.level} />],
            [
              "Confidence",
              <span key="c">
                <Confidence level={risk.confidence} />
                <span className="text-ink-dim">, {risk.confidence_value}% of the evidence was available</span>
              </span>,
            ],
          ]}
        />
      </div>
      <div className="mt-6 grid gap-6">
        <Lines
          title="Observed"
          note="Measured directly from public records or the page itself."
          items={risk.contributions.filter((c) => c.kind === "observed")}
        />
        <Lines
          title="Inferred"
          note="Our reading of the evidence. It can be wrong, so check it."
          items={risk.contributions.filter((c) => c.kind === "inferred")}
        />
      </div>
      <h3 className="mt-6 font-semibold">Evidence collected</h3>
      <ul className="mt-2 grid gap-1.5 sm:grid-cols-2">
        {risk.checks.map((c) => (
          <li key={c.name} className="flex gap-2">
            {c.done ? (
              <Check className="mt-0.5 size-4 shrink-0 text-low-ink" aria-label="Collected" />
            ) : (
              <Minus className="mt-0.5 size-4 shrink-0 text-ink-faint" aria-label="Missing" />
            )}
            <span>
              {c.name}
              {c.note && <span className="block text-[13px] text-ink-dim">{sentence(c.note)}</span>}
            </span>
          </li>
        ))}
      </ul>
      {missing.length > 0 && (
        <p className="mt-3 text-[13px] text-ink-dim">
          Missing evidence never changes the score. It only lowers the confidence.
        </p>
      )}
    </Panel>
  );
}

function WebsitePanel({ o }: { o: Observation }) {
  const w = o.website;
  if (!w)
    return (
      <Panel title="Website">
        <p>{o.page_checked ? "No page could be read." : "Page visits were turned off for this scan."}</p>
        {o.page_error && <p className="mt-1 text-ink-dim">{sentence(o.page_error)}</p>}
      </Panel>
    );
  const signs = [
    w.parked && "Looks like a parked or for-sale page",
    w.asks_for_card && "Asks for payment card details",
    w.asks_for_code && "Asks for a one-time code or PIN",
    w.obfuscated_script && "Hides code in its scripts",
    w.hidden_frames > 0 && plural(w.hidden_frames, "invisible frame"),
    w.noindex && "Asks search engines not to list it",
    w.refresh_url && `Forwards by itself to ${defang(w.refresh_url)}`,
    w.truncated && "Page was larger than 1 MB, so only the start was read",
  ].filter(Boolean) as string[];
  return (
    <Panel title="Website" aside="Read with one GET request. No script was run.">
      <Facts
        rows={[
          ["Page title", w.title || <span className="text-ink-dim">None</span>],
          ["Final address", <Mono key="u">{defang(w.url)}</Mono>],
          ["Reply", `${w.status || "Unknown"}${w.server ? `, server ${w.server}` : ""}`],
          [
            "Redirects",
            w.redirects.length ? (
              <ol key="r" className="grid gap-0.5">
                {w.redirects.map((r, i) => (
                  <li key={i}>
                    <span className="tabular-nums">{r.status}</span> <Mono>{defang(r.url)}</Mono>
                  </li>
                ))}
              </ol>
            ) : (
              "None"
            ),
          ],
          ["Shared wording", `${Math.round(w.text_similarity * 100)}% with the official page`],
          ["Shared structure", `${Math.round(w.structure_similarity * 100)}% of HTML with the official page`],
          ["Password fields", String(w.password_fields)],
          [
            "Forms",
            w.forms.length ? (
              <ul key="f" className="grid gap-0.5">
                {w.forms.map((f, i) => (
                  <li key={i}>
                    {f.method.toUpperCase()} to <Mono>{defang(f.host) || "unknown"}</Mono>
                    {f.has_password && ", with a password"}
                    {f.insecure && ", not encrypted"}
                  </li>
                ))}
              </ul>
            ) : (
              "None"
            ),
          ],
          ["Loads files from", <Names key="h" values={w.external_hosts} />],
          [
            "Site icon",
            w.icon_hash ? <Mono key="i">SHA-256 {w.icon_hash.slice(0, 24)}…</Mono> : "None found",
          ],
          [
            "Other signs",
            signs.length ? (
              <ul key="s" className="grid gap-0.5">
                {signs.map((s) => (
                  <li key={s}>{s}</li>
                ))}
              </ul>
            ) : (
              "None"
            ),
          ],
        ]}
      />
    </Panel>
  );
}

function RecordsPanels({ o }: { o: Observation }) {
  const r = o.registration;
  const rep = o.reputation;
  return (
    <>
      <div className="grid items-start gap-5 xl:grid-cols-2">
        <Panel title="DNS" aside={DNS_LABELS[o.dns_status] ?? sentence(o.dns_status)}>
          <Facts
            rows={["A", "AAAA", "MX", "NS", "TXT"].map((k) => [
              `${k} records`,
              o.dns[k] ? (
                <Names key={k} values={o.dns[k]} />
              ) : (
                <span className="text-ink-dim">None found</span>
              ),
            ])}
          />
        </Panel>
        <Panel title="Registration" aside="RDAP">
          {r?.found ? (
            <Facts
              rows={[
                [
                  "Registered",
                  r.registered ? `${date(r.registered)}, ${ago(r.registered)}` : "Not published",
                ],
                ["Updated", r.updated ? date(r.updated) : "Not published"],
                ["Expires", r.expires ? date(r.expires) : "Not published"],
                ["Registrar", r.registrar || "Not published"],
                ["Registry status", r.statuses.join(", ") || "Not published"],
                ["Source", <Mono key="s">{r.source}</Mono>],
              ]}
            />
          ) : (
            <p className="text-ink-dim">
              {o.registration_error
                ? `Not available: ${o.registration_error}`
                : "The registry has no public record for this name."}
            </p>
          )}
        </Panel>
      </div>
      <Panel title="Certificates" aside="From public logs, and from the site if it was visited" flush>
        {o.certificates.length ? (
          <Table label="Certificates">
            <thead>
              <tr>
                <Th>Issuer</Th>
                <Th>Subject</Th>
                <Th>Issued</Th>
                <Th>Expires</Th>
                <Th>Seen in</Th>
              </tr>
            </thead>
            <tbody>
              {o.certificates.map((c, i) => (
                <tr key={i}>
                  <Td>{c.issuer || "Unknown"}</Td>
                  <Td>
                    <Mono>{defang(c.subject) || "Unknown"}</Mono>
                    {c.names.length > 1 && (
                      <div className="text-[13px] text-ink-dim">{plural(c.names.length, "name")} covered</div>
                    )}
                  </Td>
                  <Td className="whitespace-nowrap">
                    {date(c.not_before)}
                    <div className="text-[13px] text-ink-dim">{c.not_before && ago(c.not_before)}</div>
                  </Td>
                  <Td className="whitespace-nowrap">{date(c.not_after)}</Td>
                  <Td>
                    {c.source === "log" ? "Certificate log" : "The site"}
                    {c.valid === false && <div className="text-high-ink">Rejected: {c.error}</div>}
                  </Td>
                </tr>
              ))}
            </tbody>
          </Table>
        ) : (
          <p className="p-5 text-ink-dim">No certificate was found for this name.</p>
        )}
      </Panel>
      {rep && (
        <Panel title="VirusTotal" aside={`Checked ${ago(rep.checked_at)}`}>
          {rep.known
            ? `${rep.malicious} vendors call it malicious and ${rep.suspicious} suspicious. ${rep.harmless} call it harmless and ${rep.undetected} have no verdict.`
            : "VirusTotal has no record of this domain."}
        </Panel>
      )}
    </>
  );
}

function CasePanel({ d }: { d: DomainCase }) {
  const analyst = useCan("analyst");
  const me = useMe();
  const members = useMembers();
  const client = useQueryClient();
  const [note, setNote] = useState("");
  const refresh = () =>
    client.invalidateQueries({ predicate: (q) => q.queryKey[0] !== "me" && q.queryKey[0] !== "meta" });
  const onError = (error: unknown) => toast.error(message(error));
  const update = useMutation({
    mutationFn: (body: Record<string, string | null>) => api(`/domains/${d.id}/case`, "PATCH", body),
    onSuccess: () => {
      toast.success("Case updated");
      void refresh();
    },
    onError,
  });
  const add = useMutation({
    mutationFn: () => api(`/domains/${d.id}/notes`, "POST", { body: note }),
    onSuccess: () => {
      setNote("");
      toast.success("Note added");
      void refresh();
    },
    onError,
  });
  const remove = useMutation({
    mutationFn: (id: string) => api(`/domains/${d.id}/notes/${id}`, "DELETE"),
    onSuccess: () => void refresh(),
    onError,
  });
  return (
    <Panel title="Case">
      <div className="grid gap-4">
        <Field label="Status">
          {(p) => (
            <Select
              {...p}
              disabled={!analyst || update.isPending}
              value={d.status}
              onChange={(e) => update.mutate({ status: e.target.value })}
            >
              {Object.entries(CASE_LABELS).map(([k, v]) => (
                <option key={k} value={k}>
                  {v}
                </option>
              ))}
            </Select>
          )}
        </Field>
        <Field label="Assigned to">
          {(p) => (
            <Select
              {...p}
              disabled={!analyst || update.isPending}
              value={d.assignee?.id ?? ""}
              onChange={(e) => update.mutate({ assignee_id: e.target.value || null })}
            >
              <option value="">Nobody</option>
              {d.assignee && !members.data?.some((m) => m.user_id === d.assignee!.id) && (
                <option value={d.assignee.id}>{d.assignee.name}</option>
              )}
              {members.data
                ?.filter((m) => m.role !== "viewer")
                .map((m) => (
                  <option key={m.user_id} value={m.user_id}>
                    {m.name}
                    {m.user_id === me.user.id ? " (you)" : ""}
                  </option>
                ))}
            </Select>
          )}
        </Field>
        {analyst && (
          <form
            className="grid gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              add.mutate();
            }}
          >
            <Field label="Add a note">
              {(p) => (
                <Textarea
                  {...p}
                  value={note}
                  maxLength={10000}
                  onChange={(e) => setNote(e.target.value)}
                  placeholder="What did you check, and what did you find?"
                />
              )}
            </Field>
            <Button
              type="submit"
              className="justify-self-end"
              disabled={!note.trim()}
              loading={add.isPending}
            >
              Save note
            </Button>
          </form>
        )}
        {d.notes.length > 0 && (
          <ul className="grid gap-4 border-t border-line pt-4">
            {d.notes.map((n) => (
              <li key={n.id}>
                <div className="flex items-center justify-between gap-2 text-[13px] text-ink-dim">
                  <span>
                    <b className="font-medium text-ink">{n.author}</b>,{" "}
                    <time title={dateTime(n.created_at)}>{ago(n.created_at)}</time>
                  </span>
                  {n.can_delete && (
                    <Confirm
                      title="Delete this note?"
                      body="It is removed for everyone. This cannot be undone."
                      action="Delete note"
                      onConfirm={() => remove.mutate(n.id)}
                      trigger={
                        <Button variant="ghost" size="icon" aria-label={`Delete note by ${n.author}`}>
                          <Trash2 />
                        </Button>
                      }
                    />
                  )}
                </div>
                <p className="leading-relaxed break-words whitespace-pre-wrap">{n.body}</p>
              </li>
            ))}
          </ul>
        )}
      </div>
    </Panel>
  );
}

function Case({ d }: { d: DomainCase }) {
  const [params, setParams] = useSearchParams();
  useTitle(d.unicode);
  const o = d.observation;
  const latest = d.history[0];
  const old = Boolean(o && latest && o.id !== latest.id);
  return (
    <>
      <PageHeader
        back={{ to: "/threats", label: "Threats" }}
        title={<DomainName name={d.unicode} official={d.official_domain} />}
        description={
          <span className="flex flex-wrap items-center gap-x-4 gap-y-1">
            <Risk score={d.score} level={d.level} />
            <span>
              Resembles <Mono>{d.official_domain}</Mono> (
              <Link to={`/brands/${d.brand.id}`} className="text-accent hover:text-ink">
                {d.brand.name}
              </Link>
              )
            </span>
            <span>{d.active ? "In use" : "No longer in use"}</span>
          </span>
        }
        actions={
          <Hint text="Copies the name with [.] so nobody can open it by accident.">
            <Button
              onClick={() =>
                navigator.clipboard.writeText(defang(d.domain)).then(
                  () => toast.success("Copied"),
                  () => toast.error("Your browser did not allow copying."),
                )
              }
            >
              <Copy aria-hidden /> Copy safely
            </Button>
          </Hint>
        }
      />
      {old && (
        <div className="mb-5 flex flex-wrap items-center justify-between gap-3 rounded-card border border-accent-strong bg-raised px-5 py-3">
          <span className="flex items-center gap-2">
            <Eye className="size-4" aria-hidden /> You are looking at evidence from {dateTime(o!.observed_at)}
            .
          </span>
          <Button size="sm" onClick={() => setParams({}, { replace: true })}>
            Show the latest
          </Button>
        </div>
      )}
      <div className="grid items-start gap-5 xl:grid-cols-[minmax(0,1fr)_340px]">
        <div className="grid min-w-0 gap-5">
          {o ? (
            <>
              <RiskPanel o={o} />
              {d.recommendations.length > 0 && (
                <Panel title="Suggested next steps">
                  <ul className="grid list-disc gap-1.5 pl-5">
                    {d.recommendations.map((r) => (
                      <li key={r}>{r}</li>
                    ))}
                  </ul>
                </Panel>
              )}
              <WebsitePanel o={o} />
              <RecordsPanels o={o} />
            </>
          ) : (
            <Panel>
              <p className="text-ink-dim">
                The detailed evidence for this name has passed its retention period.
              </p>
            </Panel>
          )}
        </div>
        <div className="grid min-w-0 gap-5">
          <CasePanel d={d} />
          <Panel title="Name">
            <Facts
              rows={[
                ["Technique", sentence(d.technique)],
                ["What differs", sentence(d.technique_detail) || "Unknown"],
                ["Punycode", <Mono key="p">{d.domain}</Mono>],
                ["Registrable name", <Mono key="r">{d.registrable}</Mono>],
                ...(d.idn.is_idn
                  ? ([
                      ["Reads as", <Mono key="a">{d.idn.reads_as}</Mono>],
                      [
                        "Alphabets",
                        d.idn.scripts.map((s) => sentence(s.toLowerCase())).join(", ") +
                          (d.idn.mixed_scripts ? " (mixed)" : ""),
                      ],
                      [
                        "Disguised letters",
                        <ul key="l">
                          {d.idn.confusables.map((c, i) => (
                            <li key={i}>
                              {c.character} is {c.code_point}, looks like {c.looks_like}
                            </li>
                          ))}
                        </ul>,
                      ],
                    ] as [string, ReactNode][])
                  : []),
                ["Found by", SOURCE_LABELS[d.source] ?? d.source],
                ["First seen", dateTime(d.first_seen)],
                ["Last seen", dateTime(d.last_seen)],
              ]}
            />
          </Panel>
          <Panel title="Score over time">
            {d.history.length > 1 ? (
              <>
                <ScoreHistory points={d.history} />
                <Field label="Evidence from" className="mt-4">
                  {(p) => (
                    <Select
                      {...p}
                      value={params.get("observation") ?? latest?.id}
                      onChange={(e) =>
                        setParams(e.target.value === latest?.id ? {} : { observation: e.target.value }, {
                          replace: true,
                        })
                      }
                    >
                      {d.history.map((h) => (
                        <option key={h.id} value={h.id}>
                          {dateTime(h.observed_at)}, scored {h.score}
                        </option>
                      ))}
                    </Select>
                  )}
                </Field>
              </>
            ) : (
              <p className="text-ink-dim">Seen in one scan so far. A chart appears after the next one.</p>
            )}
          </Panel>
          <Panel title="Timeline">
            <ol className="grid gap-4">
              {d.timeline.map((e) => (
                <li key={e.id} className="border-l-2 border-line-strong pl-3">
                  <p className="break-words">
                    {describe(e)}
                    {e.user && <span className="text-ink-dim">, by {e.user}</span>}
                  </p>
                  <p className="text-[13px] text-ink-dim">
                    {dateTime(e.at)}
                    {e.scan_id && (
                      <>
                        {", "}
                        <Link to={`/scans/${e.scan_id}`} className="text-accent hover:text-ink">
                          scan
                        </Link>
                      </>
                    )}
                  </p>
                </li>
              ))}
            </ol>
          </Panel>
        </div>
      </div>
    </>
  );
}

export default function Investigation() {
  const { id } = useParams();
  const [params] = useSearchParams();
  const chosen = params.get("observation");
  const query = useQuery({
    queryKey: ["domain", id, chosen],
    queryFn: () => api<DomainCase>(`/domains/${id}${chosen ? `?observation=${chosen}` : ""}`),
    placeholderData: (old) => old,
  });
  return <Loaded query={query}>{(d) => <Case d={d} />}</Loaded>;
}
