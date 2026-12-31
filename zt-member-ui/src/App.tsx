import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  ControllerStatus,
  Member,
  MemberPatch,
  Network,
  batchDeleteMembers,
  batchSaveMembers,
  copyText,
  createNetworkApi,
  deleteMemberApi,
  deleteNetworkApi,
  fetchControllerStatus,
  fetchMembers,
  fetchNetworks,
  fetchPeers,
  saveMember,
  saveNetwork,
  withPeerStatus,
} from './lib'
import type { AuthUser } from './passkey'
import { LoginGate } from './components/LoginGate'
import { MembersView } from './components/MembersView'
import { NetworksView } from './components/NetworksView'
import { NodeView } from './components/NodeView'
import { SecurityView } from './components/SecurityView'
import {
  BrandLogo,
  CopyIcon,
  ThemeSelector,
  ToastKind,
  ToastMessage,
  ToastStack,
  parseApiError,
} from './components/ui'

type View = 'members' | 'networks' | 'node' | 'security'

const NAV_ITEMS: { id: View; title: string; icon: React.ReactNode }[] = [
  {
    id: 'members',
    title: '成员终端',
    icon: (
      <svg
        className="w-4 h-4 shrink-0"
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
        aria-hidden="true"
      >
        <path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2" />
        <circle cx="9" cy="7" r="4" />
        <path d="M22 21v-2a4 4 0 0 0-3-3.87" />
        <path d="M16 3.13a4 4 0 0 1 0 7.75" />
      </svg>
    ),
  },
  {
    id: 'networks',
    title: '网络配置',
    icon: (
      <svg
        className="w-4 h-4 shrink-0"
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
        aria-hidden="true"
      >
        <rect x="2" y="2" width="20" height="8" rx="2" />
        <rect x="2" y="14" width="20" height="8" rx="2" />
        <path d="M6 6h.01M6 18h.01" />
      </svg>
    ),
  },
  {
    id: 'node',
    title: '节点与观测',
    icon: (
      <svg
        className="w-4 h-4 shrink-0"
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
        aria-hidden="true"
      >
        <path d="M22 12h-4l-3 9L9 3l-3 9H2" />
      </svg>
    ),
  },
  {
    id: 'security',
    title: '授权与安全',
    icon: (
      <svg
        className="w-4 h-4 shrink-0"
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
        aria-hidden="true"
      >
        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
        <path d="m9 12 2 2 4-4" />
      </svg>
    ),
  },
]

export default function App() {
  const [networks, setNetworks] = useState<Network[]>([])
  const [membersByNetwork, setMembersByNetwork] = useState<Record<string, Member[]>>({})
  const [currentNwid, setCurrentNwid] = useState('')
  const [view, setView] = useState<View>('members')
  const [authed, setAuthed] = useState<boolean>(() => {
    try {
      return localStorage.getItem('zt_auth') === '1'
    } catch {
      return false
    }
  })
  const [authUser, setAuthUser] = useState<AuthUser | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [controller, setController] = useState<ControllerStatus>({
    address: '',
    apiVersion: 0,
    databaseReady: false,
  })
  const [toasts, setToasts] = useState<ToastMessage[]>([])
  const toastIdRef = useRef(1)

  const addToast = useCallback((text: string, kind: ToastKind = 'info') => {
    const id = toastIdRef.current++
    setToasts((prev) => [...prev.slice(-3), { id, text, kind }])
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id))
    }, 3200)
  }, [])

  const dismissToast = useCallback((id: number) => {
    setToasts((prev) => prev.filter((t) => t.id !== id))
  }, [])

  // Check session on mount
  useEffect(() => {
    fetch('api/auth/me', { credentials: 'include' })
      .then(async (r) => {
        if (r.ok) {
          setAuthed(true)
          try {
            const d = await r.json()
            if (d?.user) setAuthUser(d.user as AuthUser)
          } catch {
            /* ignore */
          }
          try {
            localStorage.setItem('zt_auth', '1')
          } catch {
            /* ignore */
          }
        } else {
          setAuthed(false)
          setAuthUser(null)
          try {
            localStorage.removeItem('zt_auth')
          } catch {
            /* ignore */
          }
        }
      })
      .catch(() => {
        /* backend unreachable */
      })
  }, [])

  const reloadNetworks = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const [nets, peers] = await Promise.all([fetchNetworks(), fetchPeers()])
      let ctl: ControllerStatus = {
        address: nets[0]?.id.slice(0, 10) || '',
        apiVersion: 0,
        databaseReady: false,
      }
      try {
        ctl = await fetchControllerStatus(nets)
      } catch {
        /* non-fatal */
      }
      const byNet: Record<string, Member[]> = {}
      await Promise.all(
        nets.map(async (n) => {
          const ms = await fetchMembers(n.id)
          byNet[n.id] = withPeerStatus(ms, peers, ctl.address)
        }),
      )
      setController(ctl)
      setNetworks(nets)
      setMembersByNetwork(byNet)
      setCurrentNwid((cur) => (nets.some((n) => n.id === cur) ? cur : nets[0]?.id ?? ''))
    } catch (e) {
      setError(parseApiError(e))
    } finally {
      setLoading(false)
    }
  }, [])

  const reloadMembers = useCallback(
    async (nwid: string) => {
      if (!nwid) return
      try {
        const [ms, peers] = await Promise.all([fetchMembers(nwid), fetchPeers()])
        setMembersByNetwork((prev) => ({
          ...prev,
          [nwid]: withPeerStatus(ms, peers, controller.address || nwid.slice(0, 10)),
        }))
      } catch (e) {
        setError(parseApiError(e))
      }
    },
    [controller.address],
  )

  useEffect(() => {
    if (authed) reloadNetworks()
  }, [authed, reloadNetworks])

  // Auto-poll active network members every 15s
  useEffect(() => {
    if (!authed || !currentNwid) return
    const timer = window.setInterval(() => {
      reloadMembers(currentNwid)
    }, 15000)
    return () => window.clearInterval(timer)
  }, [authed, currentNwid, reloadMembers])

  const onAuthenticated = (user?: AuthUser) => {
    if (user) setAuthUser(user)
    try {
      localStorage.setItem('zt_auth', '1')
    } catch {
      /* ignore */
    }
    setAuthed(true)
  }

  const logout = async () => {
    try {
      await fetch('api/auth/logout', { method: 'POST', credentials: 'include' })
    } catch {
      /* ignore */
    }
    try {
      localStorage.removeItem('zt_auth')
    } catch {
      /* ignore */
    }
    setAuthUser(null)
    setAuthed(false)
  }

  const handleSaveMember = async (
    id: string,
    patch: MemberPatch,
    successMsg?: string,
  ): Promise<boolean> => {
    if (!currentNwid) return false
    try {
      await saveMember(currentNwid, id, patch)
      await reloadMembers(currentNwid)
      if (successMsg) addToast(successMsg, 'success')
      return true
    } catch (e) {
      addToast(`操作失败：${parseApiError(e)}`, 'error')
      return false
    }
  }

  const handleDeleteMember = async (id: string): Promise<boolean> => {
    if (!currentNwid) return false
    try {
      await deleteMemberApi(currentNwid, id)
      await reloadMembers(currentNwid)
      addToast(`已移除成员 ${id}`, 'warning')
      return true
    } catch (e) {
      addToast(`移除失败：${parseApiError(e)}`, 'error')
      return false
    }
  }

  const handleBatchSave = async (ids: string[], patch: MemberPatch, msg: string) => {
    if (!currentNwid) return
    const res = await batchSaveMembers(currentNwid, ids, patch)
    await reloadMembers(currentNwid)
    if (res.failed.length > 0) {
      addToast(`成功 ${res.succeeded.length} 项，失败 ${res.failed.length} 项`, 'warning')
    } else {
      addToast(msg, 'success')
    }
  }

  const handleBatchDelete = async (ids: string[]) => {
    if (!currentNwid) return
    const res = await batchDeleteMembers(currentNwid, ids)
    await reloadMembers(currentNwid)
    if (res.failed.length > 0) {
      addToast(`已移除 ${res.succeeded.length} 项，失败 ${res.failed.length} 项`, 'warning')
    } else {
      addToast(`已移除 ${res.succeeded.length} 台成员`, 'warning')
    }
  }

  const handleCreateNetwork = async (draft: Network): Promise<string | null> => {
    try {
      const nwid = await createNetworkApi(draft)
      await reloadNetworks()
      if (nwid) setCurrentNwid(nwid)
      addToast(`已创建网络「${draft.name}」`, 'success')
      return nwid
    } catch (e) {
      addToast(`创建网络失败：${parseApiError(e)}`, 'error')
      return null
    }
  }

  const handleSaveNetwork = async (
    nwid: string,
    next: Network,
    opts?: { includeRules?: boolean },
  ): Promise<boolean> => {
    try {
      await saveNetwork(nwid, next, opts)
      await reloadNetworks()
      addToast(`已保存网络「${next.name || nwid}」配置`, 'success')
      return true
    } catch (e) {
      addToast(`保存网络失败：${parseApiError(e)}`, 'error')
      return false
    }
  }

  const handleDeleteNetwork = async (nwid: string): Promise<boolean> => {
    try {
      await deleteNetworkApi(nwid)
      await reloadNetworks()
      addToast(`已删除网络 ${nwid}`, 'warning')
      return true
    } catch (e) {
      addToast(`删除网络失败：${parseApiError(e)}`, 'error')
      return false
    }
  }

  const pendingTotal = useMemo(
    () =>
      Object.values(membersByNetwork)
        .flat()
        .filter((m) => !m.authorized).length,
    [membersByNetwork],
  )

  const currentNetwork = networks.find((n) => n.id === currentNwid)
  const currentMembers = membersByNetwork[currentNwid] || []
  const currentNav = NAV_ITEMS.find((i) => i.id === view)
  const adminLabel = authUser?.displayName || authUser?.name || '管理员'
  const adminInitials = adminLabel.slice(0, 2).toUpperCase()

  if (!authed) {
    return (
      <>
        <LoginGate onAuthenticated={onAuthenticated} />
        <ToastStack toasts={toasts} onDismiss={dismissToast} />
      </>
    )
  }

  const renderNavBtn = (item: (typeof NAV_ITEMS)[number], compact: boolean) => {
    const active = view === item.id
    return (
      <button
        key={item.id}
        type="button"
        aria-current={active ? 'page' : undefined}
        onClick={() => {
          setView(item.id)
          window.scrollTo({ top: 0, behavior: 'smooth' })
        }}
        className={`nav-btn ${compact ? 'px-3 py-1.5 shrink-0' : 'w-full px-3 py-2'} rounded-lg border text-xs font-medium flex items-center gap-2 transition-colors`}
      >
        {item.icon}
        <span>{item.title}</span>
        {item.id === 'members' && pendingTotal > 0 && (
          <span
            className={`${compact ? '' : 'ml-auto'} px-1.5 py-0.5 rounded-full text-xs font-mono tabular-nums badge-warning`}
          >
            {pendingTotal}
          </span>
        )}
      </button>
    )
  }

  return (
    <div className="min-h-screen flex flex-col lg:flex-row bg-[var(--background)] text-[var(--foreground)]">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:flex-col lg:w-64 shrink-0 bg-[var(--sidebar)] border-r border-[var(--border)] sticky top-0 h-screen">
        <div className="p-4 border-b border-[var(--border)]">
          <div className="flex items-center gap-2.5">
            <div
              className="w-9 h-9 rounded-xl flex items-center justify-center shrink-0"
              style={{
                background: 'color-mix(in srgb, var(--primary) 14%, transparent)',
                border: '1px solid color-mix(in srgb, var(--primary) 28%, transparent)',
                color: 'var(--primary)',
              }}
            >
              <BrandLogo className="w-5 h-5" />
            </div>
            <div className="min-w-0">
              <div className="font-semibold text-sm tracking-tight truncate">ZT Console</div>
              <div className="text-xs text-[var(--muted-foreground)] truncate">
                {authUser?.rpId || 'ZeroTier 控制器'}
              </div>
            </div>
          </div>

          <div className="mt-3 p-2.5 rounded-lg bg-[var(--card)] border border-[var(--border)] flex items-center justify-between gap-2 text-xs">
            <div className="flex items-center gap-2 min-w-0">
              <span
                className="w-2 h-2 rounded-full shrink-0"
                style={{
                  background: controller.databaseReady
                    ? 'var(--success)'
                    : 'var(--warning)',
                }}
              />
              <span className="font-mono tabular-nums truncate">
                {controller.address || '连接中'}
              </span>
            </div>
            <span className="text-[var(--muted-foreground)] font-mono shrink-0">
              {controller.nodeVersion
                ? `v${controller.nodeVersion}`
                : controller.apiVersion
                  ? `API v${controller.apiVersion}`
                  : '—'}
            </span>
          </div>
        </div>

        <nav aria-label="主导航" className="flex-1 p-3 space-y-1 overflow-y-auto">
          {NAV_ITEMS.map((item) => renderNavBtn(item, false))}
        </nav>

        <div className="p-3 border-t border-[var(--border)] space-y-2.5">
          <ThemeSelector />
          <div className="px-2.5 py-2 rounded-lg bg-[var(--card)] border border-[var(--border)] flex items-center gap-2.5">
            <div
              className="w-8 h-8 rounded-full flex items-center justify-center text-xs font-semibold shrink-0"
              style={{
                background: 'color-mix(in srgb, var(--primary) 16%, transparent)',
                color: 'var(--primary)',
              }}
            >
              {adminInitials}
            </div>
            <div className="min-w-0 flex-1">
              <div className="text-xs font-medium truncate">{adminLabel}</div>
              <div className="text-xs text-[var(--muted-foreground)] truncate">
                Passkey 已验证会话
              </div>
            </div>
            <button
              type="button"
              onClick={logout}
              className="text-xs text-[var(--muted-foreground)] hover:text-[var(--error)] shrink-0"
              title="退出登录"
            >
              退出
            </button>
          </div>
        </div>
      </aside>

      {/* Main Column */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Sticky Top Header */}
        <header className="sticky top-0 z-20 bg-[var(--card)] border-b border-[var(--border)]">
          <div className="px-4 lg:px-6 h-14 flex items-center justify-between gap-3">
            <div className="flex items-center gap-2.5 min-w-0">
              <div
                className="lg:hidden w-8 h-8 rounded-lg flex items-center justify-center shrink-0"
                style={{
                  background: 'color-mix(in srgb, var(--primary) 14%, transparent)',
                  color: 'var(--primary)',
                }}
              >
                <BrandLogo className="w-4 h-4" />
              </div>
              <h1 className="text-base font-semibold tracking-tight truncate">
                {currentNav?.title || 'ZT Console'}
              </h1>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              {networks.length > 0 && (
                <>
                  <label htmlFor="global-net-select" className="sr-only">
                    切换当前网络
                  </label>
                  <select
                    id="global-net-select"
                    value={currentNwid}
                    onChange={(e) => setCurrentNwid(e.target.value)}
                    className="zt-input h-8 px-2.5 max-w-[150px] sm:max-w-[210px] truncate"
                  >
                    {networks.map((n) => (
                      <option key={n.id} value={n.id}>
                        {n.name || n.id}
                      </option>
                    ))}
                  </select>
                  {currentNetwork && (
                    <button
                      type="button"
                      onClick={async () => {
                        const ok = await copyText(currentNetwork.id)
                        addToast(
                          ok ? `已复制 NWID：${currentNetwork.id}` : '复制失败',
                          ok ? 'success' : 'error',
                        )
                      }}
                      title="复制当前网络 ID"
                      className="hidden sm:inline-flex items-center gap-1.5 h-8 px-2.5 rounded-lg text-xs font-mono tabular-nums border border-[var(--border)] bg-[var(--background)] hover:border-[var(--primary)] transition-colors"
                    >
                      <span>{currentNetwork.id}</span>
                      <CopyIcon className="w-3.5 h-3.5 text-[var(--muted-foreground)]" />
                    </button>
                  )}
                </>
              )}
              <div className="lg:hidden">
                <ThemeSelector compact />
              </div>
            </div>
          </div>

          {/* Mobile / Tablet Scrollable Nav */}
          <nav
            aria-label="移动端主导航"
            className="lg:hidden px-3 py-2 flex items-center gap-1.5 overflow-x-auto no-scrollbar whitespace-nowrap border-t border-[var(--card-border)]"
          >
            {NAV_ITEMS.map((item) => renderNavBtn(item, true))}
          </nav>
        </header>

        {/* Main Workspace */}
        <main className="flex-1 p-4 lg:p-6 min-w-0 space-y-4">
          {error && (
            <div
              role="alert"
              className="badge-error rounded-xl px-3.5 py-2.5 text-xs flex items-center justify-between gap-3"
            >
              <span>加载失败：{error}</span>
              <button
                type="button"
                onClick={() => setError(null)}
                className="hover:underline shrink-0"
              >
                关闭
              </button>
            </div>
          )}

          {view === 'members' && (
            <MembersView
              network={currentNetwork}
              members={currentMembers}
              controllerAddress={controller.address || currentNwid.slice(0, 10)}
              loading={loading}
              onRefresh={() => reloadMembers(currentNwid)}
              onSaveMember={handleSaveMember}
              onDeleteMember={handleDeleteMember}
              onBatchSave={handleBatchSave}
              onBatchDelete={handleBatchDelete}
              onToast={addToast}
            />
          )}

          {view === 'networks' && (
            <NetworksView
              networks={networks}
              membersByNetwork={membersByNetwork}
              loading={loading}
              onSelectMembers={(nwid) => {
                setCurrentNwid(nwid)
                setView('members')
              }}
              onCreateNetwork={handleCreateNetwork}
              onSaveNetwork={handleSaveNetwork}
              onDeleteNetwork={handleDeleteNetwork}
              onToast={addToast}
            />
          )}

          {view === 'node' && <NodeView controller={controller} onToast={addToast} />}

          {view === 'security' && (
            <SecurityView
              networks={networks}
              controller={controller}
              authUser={authUser}
              onUserUpdated={(u) => setAuthUser((prev) => ({ ...(prev ?? u), ...u }))}
              onLogout={logout}
              onToast={addToast}
            />
          )}
        </main>
      </div>

      <ToastStack toasts={toasts} onDismiss={dismissToast} />
    </div>
  )
}
