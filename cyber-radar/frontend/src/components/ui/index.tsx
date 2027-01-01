/* Components in the shadcn/ui pattern: Radix primitives, class-variance-authority and Tailwind. */
import { cva, type VariantProps } from 'class-variance-authority'
import { ChevronDown, X } from 'lucide-react'
import { Dialog as RadixDialog, Switch as RadixSwitch, Tabs as RadixTabs, Tooltip as RadixTooltip } from 'radix-ui'
import type { ComponentProps, ReactNode } from 'react'
import { cn } from '@/lib/utils'

const buttonStyles = cva(
  'inline-flex items-center justify-center gap-2 rounded-md font-medium whitespace-nowrap transition-colors disabled:pointer-events-none disabled:opacity-50 [&_svg]:size-4 [&_svg]:shrink-0',
  {
    variants: {
      variant: {
        default: 'bg-primary-strong text-white hover:bg-primary-strong/85',
        outline: 'border border-input bg-transparent hover:bg-raised',
        ghost: 'text-muted hover:bg-raised hover:text-foreground',
        destructive: 'border border-critical/50 text-critical hover:bg-critical/10',
      },
      size: { default: 'h-9 px-3.5', sm: 'h-8 px-2.5 text-[13px]', icon: 'size-9' },
    },
    defaultVariants: { variant: 'default', size: 'default' },
  },
)
export function Button({ className, variant, size, type = 'button', ...props }: ComponentProps<'button'> & VariantProps<typeof buttonStyles>) {
  return <button type={type} className={cn(buttonStyles({ variant, size }), className)} {...props} />
}
export function LinkButton({ className, variant = 'outline', size, children, ...props }: ComponentProps<'a'> & VariantProps<typeof buttonStyles>) {
  return <a className={cn(buttonStyles({ variant, size }), className)} {...props}>{children}</a>
}

export function Card({ className, ...props }: ComponentProps<'section'>) {
  return <section className={cn('min-w-0 rounded-lg border bg-card', className)} {...props} />
}
export function CardHeader({ title, note, action }: { title: ReactNode; note?: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2 px-4 pt-3.5 pb-2">
      <div className="min-w-0">
        <h2 className="font-medium">{title}</h2>
        {note && <p className="mt-0.5 text-[13px] text-muted">{note}</p>}
      </div>
      {action}
    </div>
  )
}
export const CardBody = ({ className, ...props }: ComponentProps<'div'>) => <div className={cn('px-4 pb-4', className)} {...props} />

export function Badge({ className, ...props }: ComponentProps<'span'>) {
  return (
    <span
      className={cn('inline-flex items-center gap-1 rounded border border-input px-1.5 py-0.5 text-xs leading-4 whitespace-nowrap text-muted [&_svg]:size-3', className)}
      {...props}
    />
  )
}

const field = 'h-9 w-full rounded-md border border-input bg-background px-3 text-sm placeholder:text-muted/70 disabled:opacity-50'
export const Input = ({ className, ...props }: ComponentProps<'input'>) => <input className={cn(field, className)} {...props} />
export const Textarea = ({ className, ...props }: ComponentProps<'textarea'>) => (
  <textarea className={cn(field, 'h-auto min-h-20 py-2', className)} {...props} />
)
export function Select({ className, children, ...props }: ComponentProps<'select'>) {
  return (
    <span className={cn('relative inline-flex', className)}>
      <select className={cn(field, 'appearance-none pr-8')} {...props}>{children}</select>
      <ChevronDown className="pointer-events-none absolute top-2.5 right-2.5 size-4 text-muted" />
    </span>
  )
}
export function Field({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) {
  return (
    <label className="block">
      <span className="mb-1 block text-[13px] font-medium">{label}</span>
      {children}
      {hint && <span className="mt-1 block text-xs text-muted">{hint}</span>}
    </label>
  )
}

export const Tabs = RadixTabs.Root
export const TabsContent = RadixTabs.Content
export const TabsList = ({ className, ...props }: ComponentProps<typeof RadixTabs.List>) => (
  <RadixTabs.List className={cn('flex gap-4 overflow-x-auto border-b', className)} {...props} />
)
export const TabsTrigger = ({ className, ...props }: ComponentProps<typeof RadixTabs.Trigger>) => (
  <RadixTabs.Trigger
    className={cn('-mb-px border-b-2 border-transparent px-0.5 py-2 font-medium whitespace-nowrap text-muted hover:text-foreground data-[state=active]:border-primary data-[state=active]:text-foreground', className)}
    {...props}
  />
)

export function Switch({ className, ...props }: ComponentProps<typeof RadixSwitch.Root>) {
  return (
    <RadixSwitch.Root className={cn('h-5 w-9 shrink-0 rounded-full border border-input bg-background transition-colors data-[state=checked]:bg-primary-strong', className)} {...props}>
      <RadixSwitch.Thumb className="block size-3.5 translate-x-0.5 rounded-full bg-foreground transition-transform data-[state=checked]:translate-x-4.5" />
    </RadixSwitch.Root>
  )
}

export function Tip({ text, children }: { text: ReactNode; children: ReactNode }) {
  return (
    <RadixTooltip.Root>
      <RadixTooltip.Trigger asChild>{children}</RadixTooltip.Trigger>
      <RadixTooltip.Portal>
        <RadixTooltip.Content sideOffset={6} collisionPadding={8} className="z-50 max-w-72 rounded-md border bg-raised px-2.5 py-1.5 text-[13px] shadow-lg shadow-black/40">
          {text}
        </RadixTooltip.Content>
      </RadixTooltip.Portal>
    </RadixTooltip.Root>
  )
}
export const TipProvider = RadixTooltip.Provider

export function Dialog({ open, onClose, title, children }: { open: boolean; onClose: () => void; title: string; children: ReactNode }) {
  return (
    <RadixDialog.Root open={open} onOpenChange={(next) => !next && onClose()}>
      <RadixDialog.Portal>
        <RadixDialog.Overlay className="fixed inset-0 z-40 bg-black/60" />
        <RadixDialog.Content aria-describedby={undefined} className="fixed top-[10vh] left-1/2 z-50 max-h-[80vh] w-[calc(100vw-2rem)] max-w-lg -translate-x-1/2 overflow-y-auto rounded-lg border bg-card p-4 shadow-2xl shadow-black/50">
          <div className="mb-3 flex items-center justify-between">
            <RadixDialog.Title className="text-base font-medium">{title}</RadixDialog.Title>
            <RadixDialog.Close aria-label="Close" className="text-muted hover:text-foreground"><X className="size-4" /></RadixDialog.Close>
          </div>
          {children}
        </RadixDialog.Content>
      </RadixDialog.Portal>
    </RadixDialog.Root>
  )
}

export const Table = ({ className, ...props }: ComponentProps<'table'>) => (
  <div className="relative overflow-x-auto"><table className={cn('w-full text-left text-[13px]', className)} {...props} /></div>
)
export const Th = ({ className, ...props }: ComponentProps<'th'>) => (
  <th scope="col" className={cn('border-b px-3 py-2 font-medium whitespace-nowrap text-muted first:pl-4 last:pr-4', className)} {...props} />
)
export const Td = ({ className, ...props }: ComponentProps<'td'>) => (
  <td className={cn('border-b border-border/60 px-3 py-2 align-top first:pl-4 last:pr-4', className)} {...props} />
)
