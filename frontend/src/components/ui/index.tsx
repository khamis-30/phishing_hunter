/** Reusable controls in the shadcn/ui style: Radix behaviour, our own tokens, source kept in the repo. */
import { cva, type VariantProps } from "class-variance-authority";
import { clsx, type ClassValue } from "clsx";
import { AlertTriangle, ChevronLeft, ChevronRight, Loader2, X } from "lucide-react";
import {
  AlertDialog,
  Checkbox as RCheckbox,
  Dialog as RDialog,
  Slot,
  Switch as RSwitch,
  Tooltip,
} from "radix-ui";
import { useId, type ComponentProps, type ReactElement, type ReactNode } from "react";
import { Link } from "react-router";
import { twMerge } from "tailwind-merge";
import { message } from "@/lib/api";

export const cn = (...inputs: ClassValue[]) => twMerge(clsx(inputs));

const button = cva(
  "inline-flex shrink-0 items-center justify-center gap-2 rounded-md font-medium whitespace-nowrap transition-colors disabled:opacity-50 disabled:cursor-not-allowed [&_svg]:size-4",
  {
    variants: {
      variant: {
        primary: "bg-accent-strong text-white hover:bg-[#4a7dc0]",
        secondary: "bg-raised text-ink border border-line-strong hover:bg-line",
        ghost: "text-ink-dim hover:text-ink hover:bg-raised",
        danger: "bg-[#b23a46] text-white hover:bg-[#c44652]",
      },
      size: { md: "h-9 px-3.5", sm: "h-8 px-2.5 text-[13px]", icon: "size-8" },
    },
    defaultVariants: { variant: "secondary", size: "md" },
  },
);
type ButtonProps = ComponentProps<"button"> &
  VariantProps<typeof button> & { asChild?: boolean; loading?: boolean };
export function Button({
  className,
  variant,
  size,
  asChild,
  loading,
  children,
  disabled,
  ...props
}: ButtonProps) {
  if (asChild)
    return (
      <Slot.Root className={cn(button({ variant, size }), className)} {...props}>
        {children}
      </Slot.Root>
    );
  return (
    <button
      type="button"
      className={cn(button({ variant, size }), className)}
      disabled={disabled || loading}
      {...props}
    >
      {loading && <Loader2 className="animate-spin" aria-hidden />}
      {children}
    </button>
  );
}

export function Hint({ text, children }: { text: ReactNode; children: ReactElement }) {
  return (
    <Tooltip.Root delayDuration={250}>
      <Tooltip.Trigger asChild>{children}</Tooltip.Trigger>
      <Tooltip.Portal>
        <Tooltip.Content
          sideOffset={6}
          collisionPadding={8}
          className="z-50 max-w-72 rounded-md border border-line-strong bg-raised px-3 py-2 text-[13px] leading-snug text-ink shadow-lg"
        >
          {text}
        </Tooltip.Content>
      </Tooltip.Portal>
    </Tooltip.Root>
  );
}
export const TooltipProvider = Tooltip.Provider;

const field =
  "w-full rounded-md border border-line-strong bg-canvas px-3 text-ink placeholder:text-ink-faint transition-colors hover:border-[#46608f] aria-invalid:border-high disabled:opacity-60";
export const Input = ({ className, ...props }: ComponentProps<"input">) => (
  <input className={cn(field, "h-9", className)} {...props} />
);
export const Textarea = ({ className, ...props }: ComponentProps<"textarea">) => (
  <textarea className={cn(field, "min-h-20 py-2 leading-relaxed", className)} {...props} />
);
export const Select = ({ className, ...props }: ComponentProps<"select">) => (
  <select className={cn(field, "h-9 pr-8", className)} {...props} />
);

export function Field({
  label,
  hint,
  error,
  className,
  children,
}: {
  label: string;
  hint?: ReactNode;
  error?: string;
  className?: string;
  children: (props: { id: string; "aria-describedby": string; "aria-invalid": boolean }) => ReactNode;
}) {
  const id = useId();
  return (
    <div className={cn("grid content-start gap-1.5", className)}>
      <label htmlFor={id} className="font-medium">
        {label}
      </label>
      {children({ id, "aria-describedby": `${id}-help`, "aria-invalid": Boolean(error) })}
      <p id={`${id}-help`} className={cn("text-[13px] text-ink-dim empty:hidden", error && "text-high-ink")}>
        {error ?? hint}
      </p>
    </div>
  );
}

export function Toggle({
  label,
  hint,
  checked,
  onChange,
  disabled,
}: {
  label: string;
  hint?: string;
  checked: boolean;
  onChange: (on: boolean) => void;
  disabled?: boolean;
}) {
  const id = useId();
  return (
    <div className="flex items-start justify-between gap-6">
      <div>
        <label htmlFor={id} className="font-medium">
          {label}
        </label>
        {hint && <p className="mt-0.5 text-[13px] text-ink-dim">{hint}</p>}
      </div>
      <RSwitch.Root
        id={id}
        checked={checked}
        onCheckedChange={onChange}
        disabled={disabled}
        className="mt-0.5 h-5 w-9 shrink-0 rounded-full bg-line-strong transition-colors data-[state=checked]:bg-accent-strong"
      >
        <RSwitch.Thumb className="block size-4 translate-x-0.5 rounded-full bg-white transition-transform data-[state=checked]:translate-x-[18px]" />
      </RSwitch.Root>
    </div>
  );
}

export function Check({
  label,
  hint,
  checked,
  onChange,
}: {
  label: string;
  hint?: string;
  checked: boolean;
  onChange: (on: boolean) => void;
}) {
  const id = useId();
  return (
    <div className="flex items-start gap-2.5">
      <RCheckbox.Root
        id={id}
        checked={checked}
        onCheckedChange={(v) => onChange(v === true)}
        className="mt-0.5 grid size-4 shrink-0 place-items-center rounded-sm border border-line-strong bg-canvas data-[state=checked]:border-accent-strong data-[state=checked]:bg-accent-strong"
      >
        <RCheckbox.Indicator className="text-[11px] leading-none text-white">✓</RCheckbox.Indicator>
      </RCheckbox.Root>
      <label htmlFor={id} className="leading-snug">
        {label}
        {hint && <span className="block text-[13px] text-ink-dim">{hint}</span>}
      </label>
    </div>
  );
}

export function Dialog({
  open,
  onOpenChange,
  title,
  description,
  children,
  wide,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description?: string;
  children: ReactNode;
  wide?: boolean;
}) {
  return (
    <RDialog.Root open={open} onOpenChange={onOpenChange}>
      <RDialog.Portal>
        <RDialog.Overlay className="fixed inset-0 z-40 bg-black/60" />
        <RDialog.Content
          className={cn(
            "fixed top-1/2 left-1/2 z-50 max-h-[calc(100dvh-32px)] w-[calc(100vw-32px)] -translate-x-1/2 -translate-y-1/2 overflow-y-auto rounded-lg border border-line-strong bg-surface p-6 shadow-2xl",
            wide ? "max-w-2xl" : "max-w-md",
          )}
          {...(description ? {} : { "aria-describedby": undefined })}
        >
          <RDialog.Title className="pr-8 text-lg font-semibold">{title}</RDialog.Title>
          {description && (
            <RDialog.Description className="mt-1 text-ink-dim">{description}</RDialog.Description>
          )}
          <div className="mt-5">{children}</div>
          <RDialog.Close asChild>
            <Button variant="ghost" size="icon" className="absolute top-4 right-4" aria-label="Close">
              <X />
            </Button>
          </RDialog.Close>
        </RDialog.Content>
      </RDialog.Portal>
    </RDialog.Root>
  );
}

export function Confirm({
  trigger,
  title,
  body,
  action,
  onConfirm,
}: {
  trigger: ReactElement;
  title: string;
  body: ReactNode;
  action: string;
  onConfirm: () => void;
}) {
  return (
    <AlertDialog.Root>
      <AlertDialog.Trigger asChild>{trigger}</AlertDialog.Trigger>
      <AlertDialog.Portal>
        <AlertDialog.Overlay className="fixed inset-0 z-40 bg-black/60" />
        <AlertDialog.Content className="fixed top-1/2 left-1/2 z-50 w-[calc(100vw-32px)] max-w-md -translate-x-1/2 -translate-y-1/2 rounded-lg border border-line-strong bg-surface p-6 shadow-2xl">
          <AlertDialog.Title className="text-lg font-semibold">{title}</AlertDialog.Title>
          <AlertDialog.Description className="mt-2 leading-relaxed text-ink-dim">
            {body}
          </AlertDialog.Description>
          <div className="mt-6 flex justify-end gap-2">
            <AlertDialog.Cancel asChild>
              <Button>Keep it</Button>
            </AlertDialog.Cancel>
            <AlertDialog.Action asChild>
              <Button variant="danger" onClick={onConfirm}>
                {action}
              </Button>
            </AlertDialog.Action>
          </div>
        </AlertDialog.Content>
      </AlertDialog.Portal>
    </AlertDialog.Root>
  );
}

export function Panel({
  title,
  aside,
  children,
  className,
  flush,
}: {
  title?: ReactNode;
  aside?: ReactNode;
  children: ReactNode;
  className?: string;
  flush?: boolean;
}) {
  return (
    <section className={cn("min-w-0 rounded-card border border-line bg-surface", className)}>
      {title && (
        <header className="flex min-h-12 flex-wrap items-center justify-between gap-x-4 gap-y-1 border-b border-line px-5 py-2.5">
          <h2 className="text-[15px] font-semibold">{title}</h2>
          {aside && <div className="text-[13px] text-ink-dim">{aside}</div>}
        </header>
      )}
      <div className={flush ? "" : "p-5"}>{children}</div>
    </section>
  );
}

export function PageHeader({
  title,
  description,
  actions,
  back,
}: {
  title: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  back?: { to: string; label: string };
}) {
  return (
    <header className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div className="min-w-0">
        {back && (
          <Link to={back.to} className="mb-2 inline-flex items-center gap-1 text-ink-dim hover:text-ink">
            <ChevronLeft className="size-4" aria-hidden /> {back.label}
          </Link>
        )}
        <h1 className="text-2xl leading-tight font-semibold tracking-tight break-words">{title}</h1>
        {description && <div className="mt-1 text-ink-dim">{description}</div>}
      </div>
      {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
    </header>
  );
}

export function Empty({
  title,
  children,
  action,
}: {
  title: string;
  children?: ReactNode;
  action?: ReactNode;
}) {
  return (
    <div className="px-6 py-12 text-center">
      <p className="text-base font-semibold">{title}</p>
      {children && <div className="mx-auto mt-1.5 max-w-md leading-relaxed text-ink-dim">{children}</div>}
      {action && <div className="mt-5 flex justify-center gap-2">{action}</div>}
    </div>
  );
}

export const Skeleton = ({ className }: { className?: string }) => (
  <div className={cn("animate-pulse rounded-md bg-raised", className)} />
);

export function Failure({ error, retry }: { error: unknown; retry?: () => void }) {
  return (
    <div role="alert" className="flex flex-col items-center gap-3 px-6 py-12 text-center">
      <AlertTriangle className="size-6 text-medium-ink" aria-hidden />
      <p className="max-w-md text-ink">{message(error)}</p>
      {retry && <Button onClick={retry}>Try again</Button>}
    </div>
  );
}

/** Loading, failure and data in one place, so no page forgets one of them. */
export function Loaded<T>({
  query,
  children,
  skeleton,
}: {
  query: { data: T | undefined; error: unknown; isPending: boolean; refetch: () => unknown };
  children: (data: T) => ReactNode;
  skeleton?: ReactNode;
}) {
  if (query.data !== undefined) return children(query.data);
  if (query.error) return <Failure error={query.error} retry={() => query.refetch()} />;
  return (
    <div role="status" aria-label="Loading">
      {skeleton ?? (
        <div className="grid gap-3 p-5">
          <Skeleton className="h-5 w-2/5" />
          <Skeleton className="h-5" />
          <Skeleton className="h-5 w-4/5" />
        </div>
      )}
    </div>
  );
}

export function Pager({
  page,
  size,
  total,
  onPage,
}: {
  page: number;
  size: number;
  total: number;
  onPage: (page: number) => void;
}) {
  const last = Math.max(1, Math.ceil(total / size));
  if (total === 0) return null;
  return (
    <nav
      aria-label="Pages"
      className="flex items-center justify-between gap-4 border-t border-line px-5 py-2.5 text-ink-dim"
    >
      <span className="tabular-nums">
        {(page - 1) * size + 1} to {Math.min(page * size, total)} of {total.toLocaleString("en")}
      </span>
      <span className="flex gap-1">
        <Button size="sm" disabled={page <= 1} onClick={() => onPage(page - 1)}>
          <ChevronLeft aria-hidden /> Previous
        </Button>
        <Button size="sm" disabled={page >= last} onClick={() => onPage(page + 1)}>
          Next <ChevronRight aria-hidden />
        </Button>
      </span>
    </nav>
  );
}

export const Table = ({
  children,
  className,
  label,
}: {
  children: ReactNode;
  className?: string;
  label: string;
}) => (
  <div className="overflow-x-auto" tabIndex={0} role="region" aria-label={label}>
    <table className={cn("w-full border-collapse text-left [&_tbody_tr:last-child_td]:border-0", className)}>
      {children}
    </table>
  </div>
);
export const Th = ({ className, ...props }: ComponentProps<"th">) => (
  <th
    scope="col"
    className={cn(
      "border-b border-line px-3 py-2.5 text-[13px] font-medium whitespace-nowrap text-ink-dim first:pl-5 last:pr-5",
      className,
    )}
    {...props}
  />
);
export const Td = ({ className, ...props }: ComponentProps<"td">) => (
  <td
    className={cn("border-b border-line px-3 py-2.5 align-middle first:pl-5 last:pr-5", className)}
    {...props}
  />
);
