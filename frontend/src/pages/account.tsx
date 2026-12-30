import { useMutation, useQuery } from "@tanstack/react-query";
import { useState, type FormEvent, type ReactNode } from "react";
import { Link, Navigate, useLocation, useNavigate } from "react-router";
import { DomainName, Logo } from "@/components/domain";
import { Button, Failure, Field, Input } from "@/components/ui";
import { api, ApiError, enter, message } from "@/lib/api";
import { useSession, useTitle } from "@/lib/session";
import type { Me } from "@/lib/types";

const EXAMPLES = [
  ["n0rthbank.example", "a zero for the letter o"],
  ["northbank-login.example", "an extra word that sounds official"],
  ["northbаnk.example", "a Cyrillic а that looks the same"],
] as const;

function Shell({ title, children, foot }: { title: string; children: ReactNode; foot?: ReactNode }) {
  useTitle(title);
  return (
    <div className="grid min-h-dvh lg:grid-cols-[1fr_1fr]">
      <div className="flex flex-col px-6 py-8 sm:px-12">
        <Logo />
        <div className="m-auto w-full max-w-sm py-12">
          <h1 className="mb-7 text-2xl font-semibold tracking-tight">{title}</h1>
          {children}
          {foot && <p className="mt-6 text-ink-dim">{foot}</p>}
        </div>
      </div>
      <div className="hidden border-l border-line bg-surface p-16 lg:flex lg:flex-col lg:justify-center">
        <p className="max-w-md text-[28px] text-balance leading-snug font-semibold tracking-tight">
          Find the domains pretending to be you.
        </p>
        <ul className="mt-10 grid gap-5">
          {EXAMPLES.map(([name, why]) => (
            <li key={name}>
              <DomainName name={name} official="northbank.example" className="text-lg" />
              <p className="text-ink-dim">{why}</p>
            </li>
          ))}
        </ul>
        <p className="mt-10 text-ink-faint">Detect. Investigate. Protect.</p>
      </div>
    </div>
  );
}

function useForm(path: string, target = "/") {
  const navigate = useNavigate();
  return useMutation({
    mutationFn: (body: unknown) => api<Me>(path, "POST", body),
    onSuccess: (me) => {
      enter(me);
      navigate(target, { replace: true });
    },
  });
}
const values = (e: FormEvent<HTMLFormElement>) => {
  e.preventDefault();
  return Object.fromEntries(new FormData(e.currentTarget));
};
const fieldsOf = (error: unknown) => (error instanceof ApiError ? error.fields : {});
function FormError({ error }: { error: unknown }) {
  return error ? (
    <p role="alert" className="rounded-md border border-high/50 bg-high/10 px-3 py-2 text-high-ink">
      {message(error)}
    </p>
  ) : null;
}
const link = "text-accent underline underline-offset-3 hover:text-ink";

export function Login() {
  const { state } = useLocation();
  const session = useSession();
  const target = typeof state?.from === "string" ? state.from : "/";
  const login = useForm("/auth/login", target);
  const config = useQuery({
    queryKey: ["config"],
    queryFn: () => api<{ allow_registration: boolean }>("/auth/config"),
  });
  if (session.data) return <Navigate to={target} replace />;
  return (
    <Shell
      title="Sign in"
      foot={
        config.data?.allow_registration ? (
          <>
            New here?{" "}
            <Link to="/register" className={link}>
              Create an account
            </Link>
          </>
        ) : (
          "Accounts are by invitation. Ask your administrator."
        )
      }
    >
      <form className="grid gap-4" onSubmit={(e) => login.mutate(values(e))}>
        <FormError error={login.error} />
        <Field label="Email">
          {(p) => <Input {...p} name="email" type="email" autoComplete="username" required autoFocus />}
        </Field>
        <Field label="Password">
          {(p) => <Input {...p} name="password" type="password" autoComplete="current-password" required />}
        </Field>
        <Button type="submit" variant="primary" loading={login.isPending}>
          Sign in
        </Button>
      </form>
    </Shell>
  );
}

export function Register() {
  const register = useForm("/auth/register");
  const session = useSession();
  const errors = fieldsOf(register.error);
  if (session.data && !register.isPending) return <Navigate to="/" replace />;
  return (
    <Shell
      title="Create an account"
      foot={
        <>
          Already have one?{" "}
          <Link to="/login" className={link}>
            Sign in
          </Link>
        </>
      }
    >
      <form className="grid gap-4" onSubmit={(e) => register.mutate(values(e))}>
        <FormError error={register.error} />
        <Field label="Your name" error={errors.name}>
          {(p) => <Input {...p} name="name" autoComplete="name" required maxLength={120} autoFocus />}
        </Field>
        <Field label="Email" error={errors.email}>
          {(p) => <Input {...p} name="email" type="email" autoComplete="username" required />}
        </Field>
        <Field
          label="Password"
          error={errors.password}
          hint="At least 12 characters. A short sentence works well."
        >
          {(p) => (
            <Input
              {...p}
              name="password"
              type="password"
              autoComplete="new-password"
              required
              minLength={12}
            />
          )}
        </Field>
        <Field label="Organization" error={errors.organization} hint="The company whose brands you protect.">
          {(p) => <Input {...p} name="organization" autoComplete="organization" required maxLength={120} />}
        </Field>
        <Button type="submit" variant="primary" loading={register.isPending}>
          Create account
        </Button>
      </form>
    </Shell>
  );
}

export function Invite() {
  const [token] = useState(() => location.hash.slice(1));
  const invitation = useQuery({
    queryKey: ["invitation"],
    queryFn: () =>
      api<{ email: string; role: string; organization: string; has_account: boolean }>(
        "/invitations/lookup",
        "POST",
        { token },
      ),
    retry: false,
    staleTime: Infinity,
  });
  const accept = useForm("/invitations/accept");
  const errors = fieldsOf(accept.error);
  const data = invitation.data;
  if (invitation.error)
    return (
      <Shell title="Invitation">
        <Failure error={invitation.error} />
      </Shell>
    );
  if (!data) return <Shell title="Invitation">Checking your invitation.</Shell>;
  return (
    <Shell title={`Join ${data.organization}`}>
      <form className="grid gap-4" onSubmit={(e) => accept.mutate({ ...values(e), token })}>
        <p className="text-ink-dim">
          You were invited as{" "}
          {data.role === "admin" ? "an administrator" : data.role === "analyst" ? "an analyst" : "a viewer"}{" "}
          with <b className="font-medium text-ink">{data.email}</b>.
        </p>
        <FormError error={accept.error} />
        {!data.has_account && (
          <Field label="Your name" error={errors.name}>
            {(p) => <Input {...p} name="name" autoComplete="name" required autoFocus />}
          </Field>
        )}
        <Field
          label={data.has_account ? "Password of your account" : "Choose a password"}
          error={errors.password}
          hint={data.has_account ? undefined : "At least 12 characters. A short sentence works well."}
        >
          {(p) => (
            <Input
              {...p}
              name="password"
              type="password"
              required
              autoComplete={data.has_account ? "current-password" : "new-password"}
            />
          )}
        </Field>
        <Button type="submit" variant="primary" loading={accept.isPending}>
          Join
        </Button>
      </form>
    </Shell>
  );
}
