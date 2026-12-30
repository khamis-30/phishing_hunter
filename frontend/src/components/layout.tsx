import { useQuery } from "@tanstack/react-query";
import {
  Building2,
  Check,
  ChevronsUpDown,
  FlaskConical,
  LayoutDashboard,
  LogOut,
  Menu,
  Plus,
  Radar,
  Settings,
  ShieldAlert,
  Tag,
  UserRound,
} from "lucide-react";
import { DropdownMenu } from "radix-ui";
import { useEffect, useState } from "react";
import { NavLink, Outlet, useLocation, useNavigate } from "react-router";
import { toast } from "sonner";
import { api, client, enter, message } from "@/lib/api";
import { useMe } from "@/lib/session";
import type { Me, Overview } from "@/lib/types";
import { Logo } from "./domain";
import { Button, cn, Dialog, Field, Input } from "./ui";

const NAV = [
  { to: "/", label: "Overview", icon: LayoutDashboard },
  { to: "/threats", label: "Threats", icon: ShieldAlert },
  { to: "/scans", label: "Scans", icon: Radar },
  { to: "/brands", label: "Brands", icon: Tag },
  { to: "/settings", label: "Settings", icon: Settings },
];
const item =
  "flex cursor-pointer items-center gap-2.5 rounded px-2.5 py-2 outline-none data-[highlighted]:bg-line [&_svg]:size-4";

function OrgMenu({ me }: { me: Me }) {
  const navigate = useNavigate();
  const [creating, setCreating] = useState(false);
  const [name, setName] = useState("");
  const go = async (path: string, body?: unknown) => {
    try {
      const next = await api<Me>(path, "POST", body);
      enter(next);
      setCreating(false);
      setName("");
      navigate("/");
      toast.success(`Now working in ${next.organization.name}`);
    } catch (error) {
      toast.error(message(error));
    }
  };
  return (
    <>
      <DropdownMenu.Root>
        <DropdownMenu.Trigger asChild>
          <button
            type="button"
            className="flex w-full items-center justify-between gap-2 rounded-md border border-line-strong bg-canvas px-3 py-2 text-left hover:border-[#46608f]"
          >
            <span className="min-w-0">
              <span className="block truncate font-medium">{me.organization.name}</span>
              <span className="block text-[13px] text-ink-dim capitalize">{me.organization.role}</span>
            </span>
            <ChevronsUpDown className="size-4 shrink-0 text-ink-dim" aria-hidden />
          </button>
        </DropdownMenu.Trigger>
        <DropdownMenu.Portal>
          <DropdownMenu.Content
            align="start"
            sideOffset={6}
            className="z-50 w-60 rounded-md border border-line-strong bg-raised p-1 shadow-xl"
          >
            {me.organizations.map((o) => (
              <DropdownMenu.Item
                key={o.id}
                className={item}
                onSelect={() => go("/auth/switch", { org_id: o.id })}
              >
                {o.is_demo ? <FlaskConical aria-hidden /> : <Building2 aria-hidden />}
                <span className="min-w-0 flex-1 truncate">{o.name}</span>
                {o.id === me.organization.id && <Check aria-label="Current" />}
              </DropdownMenu.Item>
            ))}
            <DropdownMenu.Separator className="my-1 h-px bg-line-strong" />
            {!me.organizations.some((o) => o.is_demo) && (
              <DropdownMenu.Item className={item} onSelect={() => go("/organizations/demo")}>
                <FlaskConical aria-hidden /> Try the demo workspace
              </DropdownMenu.Item>
            )}
            <DropdownMenu.Item className={item} onSelect={() => setCreating(true)}>
              <Plus aria-hidden /> New organization
            </DropdownMenu.Item>
          </DropdownMenu.Content>
        </DropdownMenu.Portal>
      </DropdownMenu.Root>
      <Dialog
        open={creating}
        onOpenChange={setCreating}
        title="New organization"
        description="Use one per company or client. Their brands, findings and people stay separate."
      >
        <form
          className="grid gap-5"
          onSubmit={(e) => {
            e.preventDefault();
            void go("/organizations", { name });
          }}
        >
          <Field label="Name">
            {(p) => (
              <Input {...p} required maxLength={120} value={name} onChange={(e) => setName(e.target.value)} />
            )}
          </Field>
          <Button type="submit" variant="primary" className="justify-self-end">
            Create organization
          </Button>
        </form>
      </Dialog>
    </>
  );
}

function Side({ me, close }: { me: Me; close: () => void }) {
  const navigate = useNavigate();
  const { data } = useQuery({
    queryKey: ["overview", 30],
    queryFn: () => api<Overview>("/overview?days=30"),
    refetchInterval: 30_000,
  });
  const badge: Record<string, number | undefined> = {
    "/threats": data?.totals.needs_investigation,
    "/scans": data?.totals.active_scans,
  };
  const meaning: Record<string, string> = { "/threats": "need investigation", "/scans": "active" };
  return (
    <div className="flex h-full flex-col gap-6 p-4">
      <Logo className="px-1 pt-1" />
      <OrgMenu me={me} />
      <nav aria-label="Main" className="grid gap-0.5">
        {NAV.map(({ to, label, icon: Icon }) => (
          <NavLink
            key={to}
            to={to}
            end={to === "/"}
            onClick={close}
            className={({ isActive }) =>
              cn(
                "flex items-center gap-3 rounded-md px-3 py-2 font-medium text-ink-dim transition-colors hover:bg-raised hover:text-ink",
                isActive && "bg-raised text-ink",
              )
            }
          >
            <Icon className="size-[18px]" aria-hidden />
            <span className="flex-1">{label}</span>
            {Boolean(badge[to]) && (
              <span className="rounded bg-line px-1.5 text-[13px] text-ink tabular-nums">
                {badge[to]} <span className="sr-only">{meaning[to]}</span>
              </span>
            )}
          </NavLink>
        ))}
      </nav>
      <div className="mt-auto flex items-center gap-2.5 border-t border-line pt-4">
        <UserRound className="size-4 shrink-0 text-ink-dim" aria-hidden />
        <span className="min-w-0 flex-1 truncate" title={me.user.email}>
          {me.user.name}
        </span>
        <Button
          variant="ghost"
          size="icon"
          aria-label="Sign out"
          onClick={async () => {
            try {
              await api("/auth/logout", "POST");
              client.clear();
              client.setQueryData(["me"], null);
              navigate("/login");
            } catch (error) {
              toast.error(message(error));
            }
          }}
        >
          <LogOut />
        </Button>
      </div>
    </div>
  );
}

export function Layout() {
  const me = useMe();
  const [open, setOpen] = useState(false);
  const { pathname } = useLocation();
  useEffect(() => {
    setOpen(false);
    window.scrollTo(0, 0);
  }, [pathname]);
  return (
    <div className="lg:grid lg:min-h-dvh lg:grid-cols-[248px_minmax(0,1fr)]">
      <a
        href="#main"
        className="sr-only z-50 rounded bg-accent-strong px-3 py-2 text-white focus:not-sr-only focus:fixed focus:top-2 focus:left-2"
      >
        Skip to content
      </a>
      <div className="flex items-center justify-between border-b border-line bg-surface px-4 py-3 lg:hidden">
        <Logo />
        <Button
          variant="ghost"
          size="icon"
          aria-expanded={open}
          aria-label="Menu"
          onClick={() => setOpen(!open)}
        >
          <Menu />
        </Button>
      </div>
      <aside
        className={cn(
          "border-line bg-surface max-lg:border-b lg:sticky lg:top-0 lg:h-dvh lg:border-r",
          open ? "block" : "max-lg:hidden",
        )}
      >
        <Side me={me} close={() => setOpen(false)} />
      </aside>
      <div className="min-w-0">
        {me.organization.is_demo && (
          <div role="note" className="border-b border-medium/40 bg-medium/10 px-6 py-2 text-medium-ink">
            Demonstration data. Every brand and domain here is fictional, and no scan leaves this server.
          </div>
        )}
        <main id="main" key={me.organization.id} className="mx-auto max-w-[1440px] px-4 py-7 sm:px-8">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
