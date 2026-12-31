import React, { useEffect, useId, useRef, useState } from 'react'

export type ToastKind = 'info' | 'success' | 'warning' | 'error'
export interface ToastMessage {
  id: number
  text: string
  kind: ToastKind
}

export type ThemePref = 'system' | 'light' | 'dark'

export function applyThemePref(pref: ThemePref) {
  try {
    localStorage.setItem('zt_theme', pref)
  } catch {
    /* ignore */
  }
  const dark =
    pref === 'dark' ||
    (pref === 'system' &&
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-color-scheme: dark)').matches)
  document.documentElement.dataset.theme = dark ? 'dark' : 'light'
}

export function getSavedThemePref(): ThemePref {
  try {
    const v = localStorage.getItem('zt_theme')
    if (v === 'light' || v === 'dark' || v === 'system') return v
  } catch {
    /* ignore */
  }
  return 'system'
}

export function ThemeSelector({ compact = false }: { compact?: boolean }) {
  const [pref, setPref] = useState<ThemePref>(() => getSavedThemePref())

  useEffect(() => {
    applyThemePref(pref)
    if (pref !== 'system' || typeof window === 'undefined') return
    const mq = window.matchMedia('(prefers-color-scheme: dark)')
    const listener = () => applyThemePref('system')
    mq.addEventListener?.('change', listener)
    return () => mq.removeEventListener?.('change', listener)
  }, [pref])

  const opts: { k: ThemePref; label: string }[] = [
    { k: 'system', label: '跟随系统' },
    { k: 'light', label: '浅色' },
    { k: 'dark', label: '深色' },
  ]

  if (compact) {
    return (
      <div
        className="inline-flex items-center rounded-lg p-0.5 surface-subtle border border-[var(--border)] text-xs"
        role="group"
        aria-label="外观主题"
      >
        {opts.map((o) => {
          const active = pref === o.k
          return (
            <button
              key={o.k}
              type="button"
              aria-pressed={active}
              onClick={() => setPref(o.k)}
              className={`px-2 py-1 rounded-md transition-colors ${
                active
                  ? 'bg-[var(--card)] text-[var(--foreground)] font-medium shadow-sm'
                  : 'text-[var(--muted-foreground)] hover:text-[var(--foreground)]'
              }`}
            >
              {o.k === 'system' ? '自动' : o.label}
            </button>
          )
        })}
      </div>
    )
  }

  return (
    <div
      className="flex rounded-lg p-0.5 surface-subtle border border-[var(--border)] text-xs"
      role="group"
      aria-label="外观主题"
    >
      {opts.map((o) => {
        const active = pref === o.k
        return (
          <button
            key={o.k}
            type="button"
            aria-pressed={active}
            onClick={() => setPref(o.k)}
            className={`flex-1 py-1.5 rounded-md transition-colors ${
              active
                ? 'bg-[var(--card)] text-[var(--foreground)] font-medium shadow-sm'
                : 'text-[var(--muted-foreground)] hover:text-[var(--foreground)]'
            }`}
          >
            {o.label}
          </button>
        )
      })}
    </div>
  )
}

export function ToastStack({
  toasts,
  onDismiss,
}: {
  toasts: ToastMessage[]
  onDismiss: (id: number) => void
}) {
  if (toasts.length === 0) return null
  return (
    <div
      aria-live="polite"
      className="fixed bottom-4 right-4 z-50 flex flex-col gap-2 max-w-[calc(100vw-2rem)] pointer-events-none"
    >
      {toasts.map((t) => {
        const badgeCls =
          t.kind === 'success'
            ? 'badge-success'
            : t.kind === 'error'
              ? 'badge-error'
              : t.kind === 'warning'
                ? 'badge-warning'
                : 'badge-primary'
        const badgeText =
          t.kind === 'success'
            ? '完成'
            : t.kind === 'error'
              ? '错误'
              : t.kind === 'warning'
                ? '提示'
                : '信息'
        return (
          <div
            key={t.id}
            className="pointer-events-auto px-3.5 py-2.5 rounded-xl text-xs font-medium bg-[var(--card)] border border-[var(--border)] shadow-lg flex items-center gap-2 text-[var(--foreground)]"
          >
            <span className={`px-1.5 py-0.5 rounded-md shrink-0 ${badgeCls}`}>{badgeText}</span>
            <span className="break-words">{t.text}</span>
            <button
              type="button"
              onClick={() => onDismiss(t.id)}
              aria-label="关闭通知"
              className="ml-1 text-[var(--muted-foreground)] hover:text-[var(--foreground)] shrink-0"
            >
              ×
            </button>
          </div>
        )
      })}
    </div>
  )
}

export function Switch({
  checked,
  onChange,
  disabled = false,
  ariaLabel,
}: {
  checked: boolean
  onChange: () => void
  disabled?: boolean
  ariaLabel: string
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={ariaLabel}
      disabled={disabled}
      onClick={disabled ? undefined : onChange}
      className="inline-flex items-center shrink-0 disabled:cursor-not-allowed"
    >
      <span className="switch-track" />
    </button>
  )
}

export interface TabOption<T extends string = string> {
  id: T
  label: string
  badge?: number
}

export function TabList<T extends string>({
  ariaLabel,
  tabs,
  value,
  onChange,
  className = '',
}: {
  ariaLabel: string
  tabs: TabOption<T>[]
  value: T
  onChange: (id: T) => void
  className?: string
}) {
  const containerRef = useRef<HTMLDivElement>(null)

  const onKeyDown = (e: React.KeyboardEvent) => {
    const idx = tabs.findIndex((t) => t.id === value)
    if (idx === -1) return
    let next = idx
    if (e.key === 'ArrowRight') next = (idx + 1) % tabs.length
    else if (e.key === 'ArrowLeft') next = (idx - 1 + tabs.length) % tabs.length
    else if (e.key === 'Home') next = 0
    else if (e.key === 'End') next = tabs.length - 1
    else return
    e.preventDefault()
    const target = tabs[next]
    onChange(target.id)
    const buttons = containerRef.current?.querySelectorAll<HTMLButtonElement>('[role="tab"]')
    buttons?.[next]?.focus()
  }

  return (
    <div
      ref={containerRef}
      role="tablist"
      aria-label={ariaLabel}
      onKeyDown={onKeyDown}
      className={`flex items-center gap-1 overflow-x-auto no-scrollbar ${className}`}
    >
      {tabs.map((t) => {
        const active = t.id === value
        return (
          <button
            key={t.id}
            type="button"
            role="tab"
            aria-selected={active}
            tabIndex={active ? 0 : -1}
            onClick={() => onChange(t.id)}
            className={`px-3 py-2.5 text-xs font-medium inline-flex items-center gap-1.5 transition-colors ${
              active ? '' : 'text-[var(--muted-foreground)] hover:text-[var(--foreground)]'
            }`}
          >
            <span>{t.label}</span>
            {typeof t.badge === 'number' && t.badge > 0 && (
              <span className="px-1.5 py-0.5 rounded-full text-xs font-mono tabular-nums badge-muted">
                {t.badge}
              </span>
            )}
          </button>
        )
      })}
    </div>
  )
}

export function NativeDialog({
  open,
  title,
  subtitle,
  onClose,
  maxWidthClass = 'w-[min(94vw,480px)]',
  closeLabel = '关闭',
  footer,
  children,
}: {
  open: boolean
  title: string
  subtitle?: string
  onClose: () => void
  maxWidthClass?: string
  closeLabel?: string
  footer?: React.ReactNode
  children: React.ReactNode
}) {
  const ref = useRef<HTMLDialogElement>(null)
  const titleId = useId()

  useEffect(() => {
    const dialog = ref.current
    if (!dialog) return
    if (open) {
      if (!dialog.open) dialog.showModal()
    } else if (dialog.open) {
      dialog.close()
    }
  }, [open])

  useEffect(() => {
    const dialog = ref.current
    if (!dialog || 'closedBy' in HTMLDialogElement.prototype) return
    const outside = (e: PointerEvent) => {
      const r = dialog.getBoundingClientRect()
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom
    }
    let pressedOutside = false
    const onDown = (e: PointerEvent) => {
      pressedOutside = outside(e)
    }
    const onUp = (e: PointerEvent) => {
      if (pressedOutside && outside(e) && dialog.open) dialog.close()
    }
    dialog.addEventListener('pointerdown', onDown)
    dialog.addEventListener('pointerup', onUp)
    return () => {
      dialog.removeEventListener('pointerdown', onDown)
      dialog.removeEventListener('pointerup', onUp)
    }
  }, [])

  return (
    <dialog
      ref={ref}
      aria-labelledby={titleId}
      onClose={() => {
        if (open) onClose()
      }}
      {...({ closedby: 'any' } as Record<string, string>)}
      className={`${maxWidthClass} max-h-[90vh] rounded-2xl p-0 bg-[var(--card)] text-[var(--foreground)] border border-[var(--border)] shadow-2xl overflow-hidden`}
    >
      <div className="flex items-center justify-between gap-3 px-4 py-3 border-b border-[var(--border)] shrink-0">
        <div className="min-w-0">
          <h1 id={titleId} className="text-sm font-semibold truncate">
            {title}
          </h1>
          {subtitle && (
            <div className="text-xs font-mono text-[var(--muted-foreground)] truncate mt-0.5">
              {subtitle}
            </div>
          )}
        </div>
        <button
          type="button"
          onClick={() => ref.current?.close()}
          className="zt-btn-outline px-2.5 py-1 shrink-0"
        >
          {closeLabel}
        </button>
      </div>
      <div className="overflow-y-auto flex-1">{children}</div>
      {footer && (
        <div className="px-4 py-3 border-t border-[var(--border)] surface-subtle shrink-0">
          {footer}
        </div>
      )}
    </dialog>
  )
}

export function parseApiError(e: unknown): string {
  const raw = e instanceof Error ? e.message : String(e)
  try {
    const parsed = JSON.parse(raw) as { error?: string; message?: string }
    if (parsed?.message) return parsed.message
    if (parsed?.error) return parsed.error
  } catch {
    /* ignore */
  }
  return raw
}

export function formatDuration(secs: number): string {
  if (secs % 86400 === 0) return `${secs / 86400} 天`
  if (secs % 3600 === 0) return `${secs / 3600} 小时`
  if (secs % 60 === 0) return `${secs / 60} 分钟`
  return `${secs} 秒`
}

export function formatExpiry(tsMs: number): string {
  if (!tsMs || tsMs <= 0) return '永久'
  const diff = tsMs - Date.now()
  if (diff <= 0) return '已过期'
  const h = Math.floor(diff / 3600000)
  const m = Math.floor((diff % 3600000) / 60000)
  if (h >= 24) return `剩 ${Math.ceil(h / 24)} 天`
  if (h > 0) return `剩 ${h}h ${m}m`
  return `剩 ${Math.max(1, m)}m`
}

export function timeAgo(ms: number): string {
  if (!ms || ms <= 0) return '从未上线'
  const min = Math.round((Date.now() - ms) / 60000)
  if (min < 1) return '刚刚'
  if (min < 60) return `${min} 分钟前`
  const h = Math.round(min / 60)
  if (h < 24) return `${h} 小时前`
  return `${Math.round(h / 24)} 天前`
}

export function latencyColorVar(ms: number | null | undefined): string {
  if (ms == null || ms < 0) return 'var(--muted-foreground)'
  if (ms <= 30) return 'var(--success)'
  if (ms <= 90) return 'var(--warning)'
  return 'var(--error)'
}

export function BrandLogo({ className = 'w-5 h-5' }: { className?: string }) {
  return (
    <svg
      className={className}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <circle cx="12" cy="12" r="9" />
      <path d="M8 8h8l-8 8h8" />
    </svg>
  )
}

export function CopyIcon({ className = 'w-3.5 h-3.5' }: { className?: string }) {
  return (
    <svg
      className={className}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      aria-hidden="true"
    >
      <rect x="9" y="9" width="13" height="13" rx="2" />
      <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
    </svg>
  )
}

export function RefreshIcon({ className = 'w-3.5 h-3.5' }: { className?: string }) {
  return (
    <svg
      className={className}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M3 12a9 9 0 0 1 15-6.7L21 8" />
      <path d="M21 3v5h-5" />
      <path d="M21 12a9 9 0 0 1-15 6.7L3 16" />
      <path d="M3 21v-5h5" />
    </svg>
  )
}

export function PlusIcon({ className = 'w-3.5 h-3.5' }: { className?: string }) {
  return (
    <svg
      className={className}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2.2"
      strokeLinecap="round"
      aria-hidden="true"
    >
      <path d="M12 5v14M5 12h14" />
    </svg>
  )
}
