import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Copy } from "lucide-react";
import { Tabs } from "radix-ui";
import { useState, type ReactNode } from "react";
import { useNavigate, useSearchParams } from "react-router";
import { toast } from "sonner";
import {
  Button,
  Confirm,
  Empty,
  Field,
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
import { api, ApiError, client as shared, enter, message } from "@/lib/api";
import { ago, dateTime, sentence } from "@/lib/format";
import { useCan, useMe, useMembers, useTitle } from "@/lib/session";
import type { Me, Page, Role } from "@/lib/types";

const ROLES: [Role, string][] = [
  ["viewer", "Viewer: can look at everything"],
  ["analyst", "Analyst: can also scan and work on cases"],
  ["admin", "Administrator: can also manage people"],
];
const onError = (error: unknown) => toast.error(message(error));
const errorsOf = (error: unknown) => (error instanceof ApiError ? error.fields : {});

function Account() {
  const me = useMe();
  const navigate = useNavigate();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const change = useMutation({
    mutationFn: () => api("/auth/password", "POST", { current_password: current, new_password: next }),
    onSuccess: () => {
      setCurrent("");
      setNext("");
      toast.success("Password changed. Your other devices were signed out.");
    },
  });
  const errors = errorsOf(change.error);
  return (
    <div className="grid max-w-xl gap-5">
      <Panel title="You">
        <p className="font-medium">{me.user.name}</p>
        <p className="text-ink-dim">{me.user.email}</p>
      </Panel>
      <Panel title="Change your password">
        <form
          className="grid gap-4"
          onSubmit={(e) => {
            e.preventDefault();
            change.mutate();
          }}
        >
          <input type="hidden" autoComplete="username" value={me.user.email} readOnly />
          <Field label="Current password" error={errors.current_password}>
            {(p) => (
              <Input
                {...p}
                type="password"
                autoComplete="current-password"
                required
                value={current}
                onChange={(e) => setCurrent(e.target.value)}
              />
            )}
          </Field>
          <Field
            label="New password"
            error={
              errors.password ??
              (change.error && !errors.current_password ? message(change.error) : undefined)
            }
            hint="At least 12 characters."
          >
            {(p) => (
              <Input
                {...p}
                type="password"
                autoComplete="new-password"
                minLength={12}
                required
                value={next}
                onChange={(e) => setNext(e.target.value)}
              />
            )}
          </Field>
          <Button type="submit" variant="primary" className="justify-self-start" loading={change.isPending}>
            Change password
          </Button>
        </form>
      </Panel>
      <Panel title="Other devices">
        <p className="mb-4 text-ink-dim">
          Lost a device or used a shared computer? This ends every session, including this one.
        </p>
        <Button
          onClick={() =>
            api("/auth/logout?everywhere=true", "POST").then(() => {
              shared.clear();
              shared.setQueryData(["me"], null);
              navigate("/login");
            }, onError)
          }
        >
          Sign out everywhere
        </Button>
      </Panel>
    </div>
  );
}

function People() {
  const admin = useCan("admin");
  const me = useMe();
  const client = useQueryClient();
  const members = useMembers();
  const invitations = useQuery({
    queryKey: ["invitations"],
    queryFn: () => api<{ id: string; email: string; role: Role; expires_at: string }[]>("/invitations"),
    enabled: admin,
  });
  const refresh = () => {
    void client.invalidateQueries({ queryKey: ["members"] });
    void client.invalidateQueries({ queryKey: ["invitations"] });
  };
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<Role>("analyst");
  const invite = useMutation({
    mutationFn: () => api<{ link: string; email: string }>("/invitations", "POST", { email, role }),
    onSuccess: () => {
      setEmail("");
      refresh();
    },
  });
  const act = useMutation({
    mutationFn: ({ path, method, body }: { path: string; method: string; body?: unknown }) =>
      api(path, method, body),
    onSuccess: refresh,
    onError: (error) => {
      onError(error);
      refresh();
    },
  });
  return (
    <div className="grid gap-5">
      {admin && (
        <Panel title="Invite someone">
          <form
            className="grid items-start gap-4 sm:grid-cols-[1fr_1fr_auto]"
            onSubmit={(e) => {
              e.preventDefault();
              invite.mutate();
            }}
          >
            <Field label="Email" error={invite.error ? message(invite.error) : undefined}>
              {(p) => (
                <Input
                  {...p}
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                />
              )}
            </Field>
            <Field label="Role">
              {(p) => (
                <Select {...p} value={role} onChange={(e) => setRole(e.target.value as Role)}>
                  {ROLES.map(([k, v]) => (
                    <option key={k} value={k}>
                      {v}
                    </option>
                  ))}
                </Select>
              )}
            </Field>
            <Button type="submit" variant="primary" className="sm:mt-[26px]" loading={invite.isPending}>
              Create link
            </Button>
          </form>
          {invite.data && (
            <div className="mt-5 rounded-md border border-accent-strong bg-raised p-4" role="status">
              <p>
                Send this link to <b className="font-medium">{invite.data.email}</b> yourself. It works once,
                for 7 days, and is not shown again.
              </p>
              <div className="mt-3 flex gap-2">
                <Input
                  readOnly
                  aria-label="Invitation link"
                  className="font-mono text-[13px]"
                  value={invite.data.link}
                  onFocus={(e) => e.target.select()}
                />
                <Button
                  onClick={() =>
                    navigator.clipboard.writeText(invite.data!.link).then(
                      () => toast.success("Copied"),
                      () => toast.error("Select the link and copy it by hand."),
                    )
                  }
                >
                  <Copy aria-hidden /> Copy
                </Button>
              </div>
            </div>
          )}
        </Panel>
      )}
      <Panel title="People" flush>
        <Loaded query={members}>
          {(rows) => (
            <Table label="People">
              <thead>
                <tr>
                  <Th>Name</Th>
                  <Th>Role</Th>
                  <Th>Joined</Th>
                  {admin && <Th>Last sign-in</Th>}
                  {admin && <Th />}
                </tr>
              </thead>
              <tbody>
                {rows.map((m) => (
                  <tr key={m.user_id}>
                    <Td>
                      <span className="font-medium">{m.name}</span>
                      {m.user_id === me.user.id && <span className="text-ink-dim"> (you)</span>}
                      <div className="text-[13px] text-ink-dim">{m.email}</div>
                    </Td>
                    <Td>
                      {admin && m.user_id !== me.user.id ? (
                        <Select
                          aria-label={`Role of ${m.name}`}
                          className="w-40"
                          value={m.role}
                          onChange={(e) =>
                            act.mutate({
                              path: `/members/${m.user_id}`,
                              method: "PATCH",
                              body: { role: e.target.value },
                            })
                          }
                        >
                          {ROLES.map(([k]) => (
                            <option key={k} value={k}>
                              {k === "admin" ? "Administrator" : sentence(k)}
                            </option>
                          ))}
                        </Select>
                      ) : (
                        sentence(m.role)
                      )}
                    </Td>
                    <Td className="text-ink-dim">{ago(m.joined_at)}</Td>
                    {admin && (
                      <Td className="text-ink-dim">{m.last_login_at ? ago(m.last_login_at) : "Never"}</Td>
                    )}
                    {admin && (
                      <Td className="text-right">
                        {m.user_id !== me.user.id && (
                          <Confirm
                            title={`Remove ${m.name}?`}
                            body="They lose access at once. Their notes and history stay."
                            action="Remove person"
                            onConfirm={() => act.mutate({ path: `/members/${m.user_id}`, method: "DELETE" })}
                            trigger={<Button size="sm">Remove</Button>}
                          />
                        )}
                      </Td>
                    )}
                  </tr>
                ))}
              </tbody>
            </Table>
          )}
        </Loaded>
      </Panel>
      {admin && Boolean(invitations.data?.length) && (
        <Panel title="Open invitations" flush>
          <Table label="Open invitations">
            <tbody>
              {invitations.data!.map((i) => (
                <tr key={i.id}>
                  <Td>{i.email}</Td>
                  <Td className="text-ink-dim">{sentence(i.role)}</Td>
                  <Td className="text-ink-dim">Expires {ago(i.expires_at)}</Td>
                  <Td className="text-right">
                    <Button
                      size="sm"
                      onClick={() => act.mutate({ path: `/invitations/${i.id}`, method: "DELETE" })}
                    >
                      Revoke
                    </Button>
                  </Td>
                </tr>
              ))}
            </tbody>
          </Table>
        </Panel>
      )}
    </div>
  );
}

interface OrgInfo {
  name: string;
  is_demo: boolean;
  retention_days: number;
}
function OrgForm({ org }: { org: OrgInfo }) {
  const admin = useCan("admin");
  const navigate = useNavigate();
  const client = useQueryClient();
  const [name, setName] = useState(org.name);
  const [days, setDays] = useState(org.retention_days);
  const save = useMutation({
    mutationFn: () => api("/organization", "PATCH", { name, retention_days: days }),
    onSuccess: () => {
      toast.success("Changes saved");
      void client.invalidateQueries();
    },
    onError,
  });
  return (
    <div className="grid max-w-xl gap-5">
      <Panel title="Organization">
        <form
          className="grid gap-4"
          onSubmit={(e) => {
            e.preventDefault();
            save.mutate();
          }}
        >
          <Field label="Name">
            {(p) => (
              <Input
                {...p}
                required
                maxLength={120}
                disabled={!admin}
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            )}
          </Field>
          <Field
            label="Keep history for"
            hint="Older scans, evidence and audit entries are deleted. The latest view of each domain and your notes always stay."
          >
            {(p) => (
              <Select {...p} disabled={!admin} value={days} onChange={(e) => setDays(Number(e.target.value))}>
                {[...new Set([30, 90, 180, 365, 730, 1825, org.retention_days])]
                  .sort((a, b) => a - b)
                  .map((d) => (
                    <option key={d} value={d}>
                      {d} days
                    </option>
                  ))}
              </Select>
            )}
          </Field>
          {admin && (
            <Button type="submit" variant="primary" className="justify-self-start" loading={save.isPending}>
              Save changes
            </Button>
          )}
        </form>
      </Panel>
      {org.is_demo && admin && (
        <Panel title="Demo workspace">
          <p className="mb-4 text-ink-dim">Finished looking around? You can open a fresh one at any time.</p>
          <Confirm
            title="Delete the demo workspace?"
            body="Only the fictional data goes. Your other organizations are not touched."
            action="Delete demo"
            trigger={<Button>Delete demo workspace</Button>}
            onConfirm={() =>
              api<Me>("/organizations/demo", "DELETE").then((next) => {
                enter(next);
                navigate("/");
              }, onError)
            }
          />
        </Panel>
      )}
    </div>
  );
}
function Organization() {
  const query = useQuery({ queryKey: ["organization"], queryFn: () => api<OrgInfo>("/organization") });
  return <Loaded query={query}>{(org) => <OrgForm org={org} />}</Loaded>;
}

interface AuditRow {
  id: number;
  at: string;
  action: string;
  target: string;
  detail: Record<string, unknown>;
  ip: string;
  user: string | null;
}
function Audit() {
  const [page, setPage] = useState(1);
  const query = useQuery({
    queryKey: ["audit", page],
    queryFn: () => api<Page<AuditRow>>(`/audit?page=${page}&size=50`),
    placeholderData: keepPreviousData,
  });
  return (
    <Panel title="Audit log" flush aside="Sign-ins and every change">
      <Loaded query={query}>
        {(d) =>
          d.items.length ? (
            <>
              <Table label="Audit log">
                <thead>
                  <tr>
                    <Th>When</Th>
                    <Th>Who</Th>
                    <Th>What</Th>
                    <Th>On</Th>
                    <Th>From</Th>
                  </tr>
                </thead>
                <tbody>
                  {d.items.map((e) => (
                    <tr key={e.id}>
                      <Td className="whitespace-nowrap text-ink-dim">{dateTime(e.at)}</Td>
                      <Td>{e.user ?? "Unknown"}</Td>
                      <Td>{sentence(e.action.replace(".", " ").replaceAll("_", " "))}</Td>
                      <Td className="break-all">{e.target}</Td>
                      <Td className="font-mono text-[13px] text-ink-dim">{e.ip}</Td>
                    </tr>
                  ))}
                </tbody>
              </Table>
              <Pager page={d.page} size={d.size} total={d.total} onPage={setPage} />
            </>
          ) : (
            <Empty title="Nothing recorded yet" />
          )
        }
      </Loaded>
    </Panel>
  );
}

export default function Settings() {
  useTitle("Settings");
  const admin = useCan("admin");
  const [params, setParams] = useSearchParams();
  const tabs: [string, string, ReactNode][] = [
    ["account", "Your account", <Account key="a" />],
    ["people", "People", <People key="p" />],
    ["organization", "Organization", <Organization key="o" />],
    ...(admin ? ([["audit", "Audit log", <Audit key="l" />]] as [string, string, ReactNode][]) : []),
  ];
  return (
    <>
      <PageHeader title="Settings" />
      <Tabs.Root
        value={params.get("tab") ?? "account"}
        onValueChange={(tab) => setParams({ tab }, { replace: true })}
      >
        <Tabs.List aria-label="Settings" className="mb-6 flex gap-6 overflow-x-auto border-b border-line">
          {tabs.map(([key, label]) => (
            <Tabs.Trigger
              key={key}
              value={key}
              className="-mb-px border-b-2 border-transparent pb-2.5 font-medium whitespace-nowrap text-ink-dim hover:text-ink data-[state=active]:border-accent data-[state=active]:text-ink"
            >
              {label}
            </Tabs.Trigger>
          ))}
        </Tabs.List>
        {tabs.map(([key, , body]) => (
          <Tabs.Content key={key} value={key}>
            {body}
          </Tabs.Content>
        ))}
      </Tabs.Root>
    </>
  );
}
