import React, { useEffect, useState } from 'react'
import {
  AuthStatus,
  AuthUser,
  PasskeyCapabilities,
  detectPasskeyCapabilities,
  fetchAuthStatus,
  loginWithPasskey,
  registerPasskey,
} from '../passkey'
import { BrandLogo, ThemeSelector } from './ui'

export function LoginGate({ onAuthenticated }: { onAuthenticated: (user?: AuthUser) => void }) {
  const [status, setStatus] = useState<AuthStatus | null>(null)
  const [caps, setCaps] = useState<PasskeyCapabilities | null>(null)
  const [setupToken, setSetupToken] = useState('')
  const [keyName, setKeyName] = useState('')
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  const [cancelledMsg, setCancelledMsg] = useState('')

  const loadStatus = async () => {
    setLoading(true)
    setErr('')
    try {
      const [st, cp] = await Promise.all([fetchAuthStatus(), detectPasskeyCapabilities()])
      setStatus(st)
      setCaps(cp)
    } catch (e) {
      setErr(e instanceof Error ? e.message : '无法连接后端服务')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadStatus()
  }, [])

  const insecure = caps !== null && !caps.supported

  async function onLoginClick() {
    setErr('')
    setCancelledMsg('')
    setBusy(true)
    try {
      const res = await loginWithPasskey()
      if (res.ok) {
        onAuthenticated(res.user)
        return
      }
      if (res.cancelled) {
        setCancelledMsg(res.error || '已取消验证')
      } else if (res.error) {
        setErr(res.error)
      }
    } finally {
      setBusy(false)
    }
  }

  async function onBootstrapSubmit(e: React.FormEvent) {
    e.preventDefault()
    setErr('')
    setCancelledMsg('')
    if (!setupToken.trim()) {
      setErr('请输入服务首次启动日志中的一次性绑定码')
      return
    }
    setBusy(true)
    try {
      const res = await registerPasskey({ setupToken: setupToken.trim(), name: keyName })
      if (res.ok) {
        onAuthenticated(res.user)
        return
      }
      if (res.cancelled) {
        setCancelledMsg(res.error || '已取消创建')
      } else if (res.error) {
        setErr(res.error)
      }
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="min-h-screen bg-[var(--background)] text-[var(--foreground)] flex flex-col items-center justify-center p-5 relative">
      <div className="fixed top-4 right-4">
        <ThemeSelector compact />
      </div>

      <div className="w-full max-w-[400px] bg-[var(--card)] border border-[var(--border)] rounded-2xl p-6 shadow-sm">
        <div
          className="w-12 h-12 rounded-2xl flex items-center justify-center mx-auto mb-4"
          style={{
            background: 'color-mix(in srgb, var(--primary) 14%, transparent)',
            border: '1px solid color-mix(in srgb, var(--primary) 28%, transparent)',
            color: 'var(--primary)',
          }}
        >
          <BrandLogo className="w-6 h-6" />
        </div>

        <h1 className="text-center text-lg font-semibold tracking-tight">ZeroTier 控制台</h1>
        <p className="text-center text-xs text-[var(--muted-foreground)] mt-1 mb-5">
          {status && !status.initialized ? '首次配置 · 绑定管理员 Passkey' : 'Passkey 通行密钥登录'}
        </p>

        {insecure && (
          <div className="mb-4 rounded-xl badge-warning px-3.5 py-2.5 text-xs leading-relaxed">
            Passkey 需要可信的 HTTPS 域名上下文，请通过{' '}
            <span className="font-mono break-all">
              {status?.accessUrl || 'https://one.kedyy.com/lan/console/'}
            </span>{' '}
            访问本控制台。
          </div>
        )}

        {loading ? (
          <div className="py-6 text-center text-xs text-[var(--muted-foreground)]">正在连接服务…</div>
        ) : !status ? (
          <div className="flex flex-col gap-3">
            {err && (
              <p role="alert" className="text-xs text-[var(--error)] text-center">
                {err}
              </p>
            )}
            <button type="button" onClick={loadStatus} className="zt-btn-primary w-full h-10 text-sm">
              重试
            </button>
          </div>
        ) : !status.initialized ? (
          <form onSubmit={onBootstrapSubmit} className="flex flex-col gap-3 text-xs">
            <div>
              <label htmlFor="setup-token" className="block text-[var(--muted-foreground)] mb-1">
                一次性绑定码
              </label>
              <input
                id="setup-token"
                value={setupToken}
                onChange={(e) => setSetupToken(e.target.value)}
                placeholder="如 XXXX-XXXX-XXXX-XXXX"
                autoFocus
                disabled={busy || insecure}
                className="zt-input w-full h-10 px-3 font-mono text-sm placeholder:font-sans"
              />
            </div>
            <div>
              <label htmlFor="passkey-name" className="block text-[var(--muted-foreground)] mb-1">
                通行密钥名称（可选）
              </label>
              <input
                id="passkey-name"
                value={keyName}
                onChange={(e) => setKeyName(e.target.value)}
                placeholder="如 MacBook Pro / iPhone"
                disabled={busy || insecure}
                className="zt-input w-full h-10 px-3 text-sm"
              />
            </div>

            {err && (
              <p role="alert" className="text-xs text-[var(--error)] text-center">
                {err}
              </p>
            )}
            {cancelledMsg && (
              <p className="text-xs text-[var(--muted-foreground)] text-center">{cancelledMsg}</p>
            )}

            <button
              type="submit"
              disabled={busy || insecure}
              className="zt-btn-primary mt-1 w-full h-10 text-sm"
            >
              {busy ? '等待验证…' : '创建并绑定 Passkey'}
            </button>
            <p className="text-center text-xs text-[var(--muted-foreground)] mt-2 leading-relaxed">
              绑定码见服务首次启动日志（docker logs）· RP ID{' '}
              <span className="font-mono">{status.rpId}</span>
            </p>
          </form>
        ) : (
          <div className="flex flex-col">
            <p className="text-center text-xs text-[var(--muted-foreground)] mb-4 leading-relaxed">
              支持 Touch ID / Face ID / Windows Hello、YubiKey 或跨设备扫码验证。
            </p>
            {err && (
              <p role="alert" className="text-xs text-[var(--error)] mb-3 text-center">
                {err}
              </p>
            )}
            {cancelledMsg && (
              <p className="text-xs text-[var(--muted-foreground)] mb-3 text-center">{cancelledMsg}</p>
            )}
            <button
              type="button"
              onClick={onLoginClick}
              disabled={busy || insecure}
              className="zt-btn-primary w-full h-10 text-sm"
            >
              {busy ? '等待验证…' : '使用 Passkey 登录'}
            </button>
            <div className="mt-4 pt-3 border-t border-[var(--card-border)] flex items-center justify-between text-xs text-[var(--muted-foreground)] font-mono">
              <span>RP ID</span>
              <span>{status.rpId}</span>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
