import React, { useEffect, useMemo, useState } from 'react'
import {
  AuthFilter,
  Member,
  MemberPatch,
  Network,
  SortKey,
  copyText,
  displayName,
  ipInPool,
  ipInUse,
  isControllerMember,
  isNamed,
  isValidIp,
  isValidIpv4,
  isValidNodeId,
  nextFreeIp,
  poolText,
  sortMembers,
} from '../lib'
import {
  NativeDialog,
  PlusIcon,
  RefreshIcon,
  Switch,
  ToastKind,
  formatExpiry,
  latencyColorVar,
  timeAgo,
} from './ui'

interface MembersViewProps {
  network?: Network
  members: Member[]
  controllerAddress: string
  loading: boolean
  onRefresh: () => void
  onSaveMember: (id: string, patch: MemberPatch, msg?: string) => Promise<boolean>
  onDeleteMember: (id: string) => Promise<boolean>
  onBatchSave: (ids: string[], patch: MemberPatch, msg: string) => Promise<void>
  onBatchDelete: (ids: string[]) => Promise<void>
  onToast: (text: string, kind?: ToastKind) => void
}

type ConnFilter = 'all' | 'online' | 'relay' | 'offline'

export function MembersView({
  network,
  members,
  controllerAddress,
  loading,
  onRefresh,
  onSaveMember,
  onDeleteMember,
  onBatchSave,
  onBatchDelete,
  onToast,
}: MembersViewProps) {
  const [authFilter, setAuthFilter] = useState<AuthFilter>('auth')
  const [connFilter, setConnFilter] = useState<ConnFilter>('all')
  const [search, setSearch] = useState('')
  const [sortKey, setSortKey] = useState<SortKey>('status')
  const [selectedId, setSelectedId] = useState<string | undefined>(undefined)
  const [mobileOpen, setMobileOpen] = useState(false)
  const [checkedIds, setCheckedIds] = useState<Set<string>>(new Set())
  const [preAuthOpen, setPreAuthOpen] = useState(false)
  const [busyBatch, setBusyBatch] = useState(false)

  // Pre-auth dialog fields
  const [preNodeId, setPreNodeId] = useState('')
  const [preName, setPreName] = useState('')
  const [preIp, setPreIp] = useState('')
  const [preExpiryHours, setPreExpiryHours] = useState('0')
  const [preBusy, setPreBusy] = useState(false)
  const [preErr, setPreErr] = useState('')

  // Keep checked set scoped to current members
  useEffect(() => {
    setCheckedIds((prev) => {
      const next = new Set([...prev].filter((id) => members.some((m) => m.id === id)))
      return next.size === prev.size ? prev : next
    })
  }, [members])

  // Select first member on network switch if current selection vanished
  useEffect(() => {
    if (selectedId && !members.some((m) => m.id === selectedId)) {
      setSelectedId(members[0]?.id)
    } else if (!selectedId && members.length > 0) {
      setSelectedId(members[0].id)
    }
  }, [members, selectedId])

  const kpis = useMemo(() => {
    const direct = members.filter((m) => m.authorized && m.status === 'online').length
    const relay = members.filter((m) => m.authorized && m.status === 'relay').length
    const pending = members.filter((m) => !m.authorized).length
    const lats = members
      .filter((m) => m.authorized && m.latency != null && !isControllerMember(m, controllerAddress))
      .map((m) => m.latency as number)
    const avgLat = lats.length ? Math.round(lats.reduce((a, b) => a + b, 0) / lats.length) : 0
    return { direct, relay, pending, avgLat, lats: lats.slice(0, 7) }
  }, [members, controllerAddress])

  const authCounts = useMemo(
    () => ({
      auth: members.filter((m) => m.authorized).length,
      unauth: members.filter((m) => !m.authorized).length,
    }),
    [members],
  )

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase()
    const base = members.filter((m) => {
      if (authFilter === 'auth' ? !m.authorized : m.authorized) return false
      if (connFilter !== 'all' && m.status !== connFilter) return false
      if (!q) return true
      return (
        m.name.toLowerCase().includes(q) ||
        m.id.toLowerCase().includes(q) ||
        m.ipAssignments.some((ip) => ip.toLowerCase().includes(q)) ||
        (m.version || '').toLowerCase().includes(q)
      )
    })
    return sortMembers(base, sortKey)
  }, [members, authFilter, connFilter, search, sortKey])

  const selected = members.find((m) => m.id === selectedId) || null
  const allVisibleChecked = filtered.length > 0 && filtered.every((m) => checkedIds.has(m.id))

  const toggleAllVisible = (checked: boolean) => {
    if (checked) {
      setCheckedIds(new Set(filtered.map((m) => m.id)))
    } else {
      setCheckedIds(new Set())
    }
  }

  const toggleOne = (id: string) => {
    setCheckedIds((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  const runBatch = async (kind: 'authorize' | 'deauthorize' | 'temp2h' | 'delete') => {
    const ids = [...checkedIds]
    if (ids.length === 0) return
    if (kind === 'delete') {
      const safeIds = ids.filter((id) => !controllerAddress || id.toLowerCase() !== controllerAddress.toLowerCase())
      if (safeIds.length === 0) {
        onToast('控制器自身节点受保护，无法批量删除', 'warning')
        return
      }
      const ok = window.confirm(
        `确定移除选中的 ${safeIds.length} 台成员？${safeIds.length < ids.length ? '（已自动跳过控制器节点）' : ''}此操作不可撤销。`,
      )
      if (!ok) return
      setBusyBatch(true)
      try {
        await onBatchDelete(safeIds)
        setCheckedIds(new Set())
      } finally {
        setBusyBatch(false)
      }
      return
    }
    setBusyBatch(true)
    try {
      if (kind === 'authorize') {
        await onBatchSave(ids, { authorized: true }, `已批量授权 ${ids.length} 项`)
      } else if (kind === 'deauthorize') {
        const safeIds = ids.filter((id) => !controllerAddress || id.toLowerCase() !== controllerAddress.toLowerCase())
        if (safeIds.length === 0) {
          onToast('控制器自身节点受保护，已跳过撤销', 'warning')
          return
        }
        await onBatchSave(safeIds, { authorized: false }, `已批量撤销 ${safeIds.length} 项`)
      } else if (kind === 'temp2h') {
        await onBatchSave(
          ids,
          { authorized: true, authenticationExpiryTime: Date.now() + 2 * 3600 * 1000 },
          `已批量设为 2 小时临时授权（${ids.length} 项）`,
        )
      }
      setCheckedIds(new Set())
    } finally {
      setBusyBatch(false)
    }
  }

  const submitPreAuth = async (e: React.FormEvent) => {
    e.preventDefault()
    setPreErr('')
    const id = preNodeId.trim().toLowerCase()
    if (!isValidNodeId(id)) {
      setPreErr('节点 ID 必须是 10 位十六进制字符')
      return
    }
    const ip = preIp.trim()
    if (ip) {
      if (!isValidIp(ip)) {
        setPreErr('IP 格式不正确（支持 IPv4 或 IPv6）')
        return
      }
      if (ipInUse(ip, members, id)) {
        setPreErr('该 IP 已被其他成员占用')
        return
      }
      if (isValidIpv4(ip) && !ipInPool(ip, network)) {
        setPreErr('IPv4 不在本网络地址池范围内')
        return
      }
    }
    const hours = Number(preExpiryHours)
    const patch: MemberPatch = {
      authorized: true,
      name: preName.trim() || undefined,
      ipAssignments: ip ? [ip] : undefined,
      authenticationExpiryTime: hours > 0 ? Date.now() + hours * 3600 * 1000 : 0,
    }
    setPreBusy(true)
    try {
      const ok = await onSaveMember(id, patch, `已预授权节点 ${id}`)
      if (ok) {
        setPreNodeId('')
        setPreName('')
        setPreIp('')
        setPreExpiryHours('0')
        setPreAuthOpen(false)
        setAuthFilter('auth')
        setSelectedId(id)
      }
    } finally {
      setPreBusy(false)
    }
  }

  const suggested = nextFreeIp(members, network)
  const bars =
    kpis.lats.length > 0
      ? [...kpis.lats, ...Array(Math.max(0, 7 - kpis.lats.length)).fill(0)].slice(0, 7)
      : [0, 0, 0, 0, 0, 0, 0]
  const maxBar = Math.max(40, ...bars)

  return (
    <div className="space-y-4">
      {/* KPI Cards */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        <div className="bg-[var(--card)] border border-[var(--border)] rounded-xl p-3.5">
          <div className="text-xs text-[var(--muted-foreground)] flex items-center justify-between">
            <span>在线直连</span>
            <span className="w-2 h-2 rounded-full" style={{ background: 'var(--success)' }} />
          </div>
          <div className="text-2xl font-semibold font-mono tabular-nums mt-1">{kpis.direct}</div>
          <div className="text-xs text-[var(--muted-foreground)] mt-1">P2P UDP 直通</div>
        </div>

        <div className="bg-[var(--card)] border border-[var(--border)] rounded-xl p-3.5">
          <div className="text-xs text-[var(--muted-foreground)] flex items-center justify-between">
            <span>中继连接 (Relay)</span>
            <span className="w-2 h-2 rounded-full" style={{ background: 'var(--warning)' }} />
          </div>
          <div className="text-2xl font-semibold font-mono tabular-nums mt-1">{kpis.relay}</div>
          <div className="text-xs text-[var(--muted-foreground)] mt-1">经 Moon / Planet 转发</div>
        </div>

        <div className="bg-[var(--card)] border border-[var(--border)] rounded-xl p-3.5">
          <div className="text-xs text-[var(--muted-foreground)] flex items-center justify-between">
            <span>待审批终端</span>
            <span className="w-2 h-2 rounded-full" style={{ background: 'var(--primary)' }} />
          </div>
          <div className="text-2xl font-semibold font-mono tabular-nums mt-1">{kpis.pending}</div>
          <div className="text-xs text-[var(--muted-foreground)] mt-1">未授权入网请求</div>
        </div>

        <div className="bg-[var(--card)] border border-[var(--border)] rounded-xl p-3.5 flex items-end justify-between gap-2">
          <div className="min-w-0">
            <div className="text-xs text-[var(--muted-foreground)]">平均延迟</div>
            <div className="text-2xl font-semibold font-mono tabular-nums mt-1">
              {kpis.avgLat}
              <span className="text-xs font-normal text-[var(--muted-foreground)] ml-1">ms</span>
            </div>
            <div className="text-xs text-[var(--muted-foreground)] mt-1">当前在线节点采样</div>
          </div>
          <svg width="56" height="36" viewBox="0 0 56 36" aria-hidden="true" className="shrink-0">
            {bars.map((val, idx) => {
              const h = val > 0 ? Math.max(6, Math.round((val / maxBar) * 30)) : 4
              return (
                <rect
                  key={idx}
                  x={idx * 8}
                  y={36 - h}
                  width="5"
                  height={h}
                  rx="2"
                  fill={
                    val > 0
                      ? 'color-mix(in srgb, var(--primary) 75%, transparent)'
                      : 'color-mix(in srgb, var(--foreground) 12%, transparent)'
                  }
                />
              )
            })}
          </svg>
        </div>
      </div>

      {/* Master-Detail */}
      <div className="flex flex-col xl:flex-row gap-4 items-start min-w-0">
        <div className="flex-1 w-full min-w-0 space-y-3">
          {/* Toolbar */}
          <div className="bg-[var(--card)] border border-[var(--border)] rounded-xl p-3 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div
                className="inline-flex rounded-lg p-0.5 surface-subtle border border-[var(--border)] text-xs"
                role="group"
                aria-label="认证状态筛选"
              >
                {([
                  ['auth', `已认证 (${authCounts.auth})`],
                  ['unauth', `未认证 (${authCounts.unauth})`],
                ] as [AuthFilter, string][]).map(([key, label]) => {
                  const active = authFilter === key
                  return (
                    <button
                      key={key}
                      type="button"
                      aria-pressed={active}
                      onClick={() => {
                        setAuthFilter(key)
                        setCheckedIds(new Set())
                      }}
                      className={`px-3 py-1.5 rounded-md font-medium transition-colors ${
                        active
                          ? 'bg-[var(--card)] text-[var(--foreground)] shadow-sm'
                          : 'text-[var(--muted-foreground)] hover:text-[var(--foreground)]'
                      }`}
                    >
                      {label}
                    </button>
                  )
                })}
              </div>

              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={onRefresh}
                  disabled={loading}
                  className="zt-btn-outline inline-flex items-center gap-1.5 h-8 px-2.5"
                >
                  <RefreshIcon />
                  <span>刷新</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setPreErr('')
                    setPreAuthOpen(true)
                  }}
                  className="zt-btn-primary inline-flex items-center gap-1.5 h-8 px-3"
                >
                  <PlusIcon />
                  <span>预授权成员</span>
                </button>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <div className="relative flex-1 min-w-[180px]">
                <svg
                  className="w-4 h-4 text-[var(--muted-foreground)] absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="2"
                  aria-hidden="true"
                >
                  <circle cx="11" cy="11" r="8" />
                  <path d="m21 21-4.3-4.3" />
                </svg>
                <input
                  type="search"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="搜索备注名、Node ID、IP 或版本…"
                  className="zt-input w-full h-8 pl-8 pr-3"
                />
              </div>
              <select
                aria-label="连接状态筛选"
                value={connFilter}
                onChange={(e) => setConnFilter(e.target.value as ConnFilter)}
                className="zt-input h-8 px-2.5"
              >
                <option value="all">全部连接</option>
                <option value="online">直连</option>
                <option value="relay">中继 (Relay)</option>
                <option value="offline">离线</option>
              </select>
              <select
                aria-label="成员排序"
                value={sortKey}
                onChange={(e) => setSortKey(e.target.value as SortKey)}
                className="zt-input h-8 px-2.5"
              >
                <option value="status">按在线状态</option>
                <option value="ip">按 IP</option>
                <option value="name">按名称</option>
                <option value="latency">按延迟升序</option>
                <option value="lastSeen">按最近活跃</option>
                <option value="version">按版本</option>
              </select>
            </div>
          </div>

          {/* Floating Batch Action Bar */}
          {checkedIds.size > 0 && (
            <div
              className="rounded-xl px-3.5 py-2.5 border flex flex-wrap items-center justify-between gap-2 text-xs"
              style={{
                borderColor: 'color-mix(in srgb, var(--primary) 45%, var(--border))',
                background: 'color-mix(in srgb, var(--primary) 8%, var(--card))',
              }}
            >
              <div className="font-medium flex items-center gap-2">
                <span className="badge-primary px-2 py-0.5 rounded-full font-mono tabular-nums">
                  已选 {checkedIds.size} 项
                </span>
                <span className="text-[var(--muted-foreground)] hidden sm:inline">
                  批量操作会并发写入控制器
                </span>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                <button
                  type="button"
                  disabled={busyBatch}
                  onClick={() => runBatch('authorize')}
                  className="zt-btn-outline px-2.5 py-1.5"
                >
                  批量授权
                </button>
                <button
                  type="button"
                  disabled={busyBatch}
                  onClick={() => runBatch('deauthorize')}
                  className="zt-btn-outline px-2.5 py-1.5"
                >
                  批量撤销
                </button>
                <button
                  type="button"
                  disabled={busyBatch}
                  onClick={() => runBatch('temp2h')}
                  className="zt-btn-outline px-2.5 py-1.5"
                >
                  限时 2h
                </button>
                <button
                  type="button"
                  disabled={busyBatch}
                  onClick={() => runBatch('delete')}
                  className="px-2.5 py-1.5 rounded-lg font-medium badge-error disabled:opacity-50"
                >
                  批量删除
                </button>
                <button
                  type="button"
                  onClick={() => setCheckedIds(new Set())}
                  className="px-2 py-1.5 rounded-lg text-[var(--muted-foreground)] hover:text-[var(--foreground)]"
                >
                  取消
                </button>
              </div>
            </div>
          )}

          {/* Member Table */}
          <div className="bg-[var(--card)] border border-[var(--border)] rounded-xl overflow-hidden">
            <div tabIndex={0} role="region" aria-label="成员终端列表" className="overflow-x-auto">
              <table className="data-table w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-[var(--border)] text-[var(--muted-foreground)]">
                    <th scope="col" className="w-10 px-3 py-2.5">
                      <input
                        type="checkbox"
                        checked={allVisibleChecked}
                        onChange={(e) => toggleAllVisible(e.target.checked)}
                        aria-label="全选当前列表成员"
                        className="rounded accent-[var(--primary)]"
                      />
                    </th>
                    <th scope="col" className="px-3 py-2.5 font-medium whitespace-nowrap">
                      终端名称 / Node ID
                    </th>
                    <th scope="col" className="px-3 py-2.5 font-medium whitespace-nowrap">
                      状态与延迟
                    </th>
                    <th scope="col" className="px-3 py-2.5 font-medium whitespace-nowrap">
                      IP 地址
                    </th>
                    <th scope="col" className="px-3 py-2.5 font-medium whitespace-nowrap">
                      授权与期限
                    </th>
                    <th scope="col" className="px-3 py-2.5 font-medium whitespace-nowrap">
                      版本
                    </th>
                    <th scope="col" className="px-3 py-2.5 font-medium whitespace-nowrap text-right">
                      操作
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--card-border)]">
                  {loading && members.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="px-4 py-10 text-center text-[var(--muted-foreground)]">
                        加载中…
                      </td>
                    </tr>
                  ) : filtered.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="px-4 py-10 text-center text-[var(--muted-foreground)]">
                        {authFilter === 'unauth'
                          ? '当前没有待审批的终端'
                          : '当前筛选条件下没有匹配的成员终端'}
                      </td>
                    </tr>
                  ) : (
                    filtered.map((m) => {
                      const isCtl = isControllerMember(m, controllerAddress)
                      const isSel = m.id === selectedId
                      const isChk = checkedIds.has(m.id)
                      const expText = formatExpiry(m.authenticationExpiryTime)
                      const isExpired = m.authenticationExpiryTime > 0 && m.authenticationExpiryTime <= Date.now()
                      return (
                        <tr
                          key={m.id}
                          onClick={() => {
                            setSelectedId(m.id)
                            if (window.innerWidth < 1280) setMobileOpen(true)
                          }}
                          className={`cursor-pointer transition-colors ${isSel ? 'row-selected' : 'row-hover'}`}
                        >
                          <td className="px-3 py-3" onClick={(e) => e.stopPropagation()}>
                            <input
                              type="checkbox"
                              checked={isChk}
                              onChange={() => toggleOne(m.id)}
                              aria-label={`选择 ${displayName(m)}`}
                              className="rounded accent-[var(--primary)]"
                            />
                          </td>
                          <td className="px-3 py-3 min-w-[180px]">
                            <div className="font-medium text-[var(--foreground)] flex items-center gap-1.5 flex-wrap">
                              <span className={isNamed(m) ? '' : 'text-[var(--muted-foreground)]'}>
                                {isNamed(m) ? m.name : '未命名设备'}
                              </span>
                              {isCtl && <span className="badge-accent px-1.5 py-0.5 rounded text-xs">控制器</span>}
                              {m.isBonded && <span className="badge-primary px-1.5 py-0.5 rounded text-xs">Bond</span>}
                            </div>
                            <div className="font-mono text-[var(--muted-foreground)] mt-0.5">{m.id}</div>
                          </td>
                          <td className="px-3 py-3 whitespace-nowrap">
                            {isCtl ? (
                              <span className="badge-accent px-2 py-0.5 rounded-full">控制器在线</span>
                            ) : m.status === 'online' ? (
                              <span className="badge-success px-2 py-0.5 rounded-full font-mono tabular-nums">
                                直连{m.latency != null ? ` ${m.latency}ms` : ''}
                              </span>
                            ) : m.status === 'relay' ? (
                              <span className="badge-warning px-2 py-0.5 rounded-full font-mono tabular-nums">
                                中继{m.latency != null ? ` ${m.latency}ms` : ''}
                              </span>
                            ) : (
                              <span className="badge-muted px-2 py-0.5 rounded-full">离线</span>
                            )}
                          </td>
                          <td className="px-3 py-3 whitespace-nowrap">
                            {m.ipAssignments.length > 0 ? (
                              <span className="inline-flex items-center gap-1 font-mono tabular-nums">
                                <span>{m.ipAssignments[0]}</span>
                                {m.ipAssignments.length > 1 && (
                                  <span className="badge-muted px-1.5 py-0.5 rounded font-mono">
                                    +{m.ipAssignments.length - 1}
                                  </span>
                                )}
                              </span>
                            ) : (
                              <span className="text-[var(--muted-foreground)]">待分配</span>
                            )}
                          </td>
                          <td className="px-3 py-3 whitespace-nowrap">
                            {!m.authorized ? (
                              <span className="badge-warning px-2 py-0.5 rounded-full">未授权</span>
                            ) : isExpired ? (
                              <span className="badge-error px-2 py-0.5 rounded-full">已过期</span>
                            ) : m.authenticationExpiryTime > 0 ? (
                              <span className="badge-primary px-2 py-0.5 rounded-full font-mono">
                                {expText}
                              </span>
                            ) : (
                              <span className="badge-success px-2 py-0.5 rounded-full">永久</span>
                            )}
                          </td>
                          <td className="px-3 py-3 font-mono text-[var(--muted-foreground)] whitespace-nowrap">
                            {m.version || '—'}
                          </td>
                          <td className="px-3 py-3 text-right whitespace-nowrap" onClick={(e) => e.stopPropagation()}>
                            <button
                              type="button"
                              onClick={() =>
                                onSaveMember(
                                  m.id,
                                  { authorized: !m.authorized },
                                  `${m.authorized ? '已撤销' : '已授权'} ${displayName(m)}`,
                                )
                              }
                              className="zt-btn-outline px-2.5 py-1"
                            >
                              {m.authorized ? '撤销' : '授权'}
                            </button>
                          </td>
                        </tr>
                      )
                    })
                  )}
                </tbody>
              </table>
            </div>
          </div>
          <p className="xl:hidden text-xs text-[var(--muted-foreground)] px-1">
            提示：点击任意成员行打开详情抽屉（支持多 IP 增删、限时授权与连接诊断）。
          </p>
        </div>

        {/* Desktop Right Inspector (>= xl) */}
        <aside className="hidden xl:block w-[340px] shrink-0 bg-[var(--card)] border border-[var(--border)] rounded-xl sticky top-20 overflow-hidden">
          <MemberInspector
            member={selected}
            network={network}
            allMembers={members}
            controllerAddress={controllerAddress}
            suggestedIp={suggested}
            onSave={onSaveMember}
            onDelete={async (id) => {
              const ok = await onDeleteMember(id)
              if (ok && selectedId === id) setSelectedId(undefined)
              return ok
            }}
            onToast={onToast}
          />
        </aside>
      </div>

      {/* Tablet / Mobile Member Inspector Dialog (< xl) */}
      <NativeDialog
        open={mobileOpen && !!selected}
        title={selected ? displayName(selected) : '成员详情'}
        subtitle={selected?.id}
        onClose={() => setMobileOpen(false)}
        maxWidthClass="w-[min(94vw,440px)]"
      >
        <MemberInspector
          member={selected}
          network={network}
          allMembers={members}
          controllerAddress={controllerAddress}
          suggestedIp={suggested}
          onSave={onSaveMember}
          onDelete={async (id) => {
            const ok = await onDeleteMember(id)
            if (ok) {
              setMobileOpen(false)
              setSelectedId(undefined)
            }
            return ok
          }}
          onToast={onToast}
        />
      </NativeDialog>

      {/* Pre-authorize Member Dialog */}
      <NativeDialog
        open={preAuthOpen}
        title="预授权 / 手动添加成员"
        onClose={() => setPreAuthOpen(false)}
        maxWidthClass="w-[min(94vw,460px)]"
      >
        <form onSubmit={submitPreAuth} className="p-4 space-y-3 text-xs">
          <p className="text-[var(--muted-foreground)] leading-relaxed">
            在设备首次 <span className="font-mono">join</span> 前预先录入 10 位 Node ID，提前完成授权并锁定固定 IP。
          </p>
          {preErr && (
            <div role="alert" className="badge-error px-3 py-2 rounded-lg">
              {preErr}
            </div>
          )}
          <div>
            <label htmlFor="pre-auth-node" className="block font-medium mb-1">
              节点 ID（10 位十六进制）
            </label>
            <input
              id="pre-auth-node"
              required
              maxLength={10}
              value={preNodeId}
              onChange={(e) => setPreNodeId(e.target.value)}
              placeholder="例如：deadbeef01"
              className="zt-input w-full h-9 px-3 font-mono"
              autoFocus
            />
          </div>
          <div>
            <label htmlFor="pre-auth-name" className="block font-medium mb-1">
              设备备注名称（可选）
            </label>
            <input
              id="pre-auth-name"
              value={preName}
              onChange={(e) => setPreName(e.target.value)}
              placeholder="例如：备用 NAS / 出差笔记本"
              className="zt-input w-full h-9 px-3"
            />
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <div className="flex items-center justify-between mb-1">
                <label htmlFor="pre-auth-ip" className="font-medium">
                  预留 IP（可选）
                </label>
                <button
                  type="button"
                  onClick={() => setPreIp(suggested)}
                  className="text-[var(--link)] hover:underline font-mono"
                >
                  建议 {suggested}
                </button>
              </div>
              <input
                id="pre-auth-ip"
                value={preIp}
                onChange={(e) => setPreIp(e.target.value)}
                placeholder={suggested}
                className="zt-input w-full h-9 px-3 font-mono"
              />
            </div>
            <div>
              <label htmlFor="pre-auth-expiry" className="block font-medium mb-1">
                授权有效期
              </label>
              <select
                id="pre-auth-expiry"
                value={preExpiryHours}
                onChange={(e) => setPreExpiryHours(e.target.value)}
                className="zt-input w-full h-9 px-2.5"
              >
                <option value="0">永久授权</option>
                <option value="1">1 小时（临时）</option>
                <option value="4">4 小时（临时）</option>
                <option value="24">24 小时（临时）</option>
                <option value="168">7 天（临时）</option>
              </select>
            </div>
          </div>
          <div className="flex items-center justify-end gap-2 pt-3 border-t border-[var(--border)]">
            <button
              type="button"
              onClick={() => setPreAuthOpen(false)}
              className="zt-btn-outline h-8 px-3"
            >
              取消
            </button>
            <button type="submit" disabled={preBusy} className="zt-btn-primary h-8 px-4">
              {preBusy ? '提交中…' : '立即预授权'}
            </button>
          </div>
        </form>
      </NativeDialog>
    </div>
  )
}

function MemberInspector({
  member,
  network,
  allMembers,
  controllerAddress,
  suggestedIp,
  onSave,
  onDelete,
  onToast,
}: {
  member: Member | null
  network?: Network
  allMembers: Member[]
  controllerAddress: string
  suggestedIp: string
  onSave: (id: string, patch: MemberPatch, msg?: string) => Promise<boolean>
  onDelete: (id: string) => Promise<boolean>
  onToast: (text: string, kind?: ToastKind) => void
}) {
  const [nameDraft, setNameDraft] = useState('')
  const [ips, setIps] = useState<string[]>([])
  const [newIp, setNewIp] = useState('')
  const [ipErr, setIpErr] = useState('')
  const [tags, setTags] = useState<[number, number][]>([])
  const [newTagId, setNewTagId] = useState('')
  const [newTagVal, setNewTagVal] = useState('1')
  const [caps, setCaps] = useState<number[]>([])
  const [newCapId, setNewCapId] = useState('')
  const [expiryMs, setExpiryMs] = useState(0)
  const [saving, setSaving] = useState(false)

  useEffect(() => {
    if (!member) return
    setNameDraft(member.name)
    setIps([...member.ipAssignments])
    setTags(member.tags.map((t) => [t[0], t[1]]))
    setCaps([...member.capabilities])
    setExpiryMs(member.authenticationExpiryTime || 0)
    setNewIp('')
    setIpErr('')
    setNewTagId('')
    setNewCapId('')
  }, [member?.id, member?.name, member?.ipAssignments.join(','), member?.authenticationExpiryTime, JSON.stringify(member?.tags), JSON.stringify(member?.capabilities)])

  if (!member) {
    return (
      <div className="p-8 text-center text-xs text-[var(--muted-foreground)] leading-relaxed">
        请选择左侧列表中的成员以查看详情、增删多 IP、设置限时授权与诊断连接路径。
      </div>
    )
  }

  const isCtl = isControllerMember(member, controllerAddress)

  const addIp = (rawVal?: string) => {
    const val = (rawVal ?? newIp).trim()
    setIpErr('')
    if (!val) return
    if (!isValidIp(val)) {
      setIpErr('IP 格式不正确（支持 IPv4 / IPv6）')
      return
    }
    if (ips.some((x) => x.toLowerCase() === val.toLowerCase())) {
      setIpErr('列表中已存在该 IP')
      return
    }
    if (ipInUse(val, allMembers, member.id)) {
      setIpErr('该 IP 已被网络内其他成员占用')
      return
    }
    if (isValidIpv4(val) && !ipInPool(val, network)) {
      setIpErr(`不在本网络 IP 池范围内（${poolText(network)}）`)
      return
    }
    setIps((prev) => [...prev, val])
    setNewIp('')
  }

  const addTag = () => {
    const id = Number(newTagId)
    const val = Number(newTagVal)
    if (!Number.isInteger(id) || id < 0 || !Number.isInteger(val) || val < 0) {
      onToast('标签 ID 和 Value 须为非负整数', 'warning')
      return
    }
    setTags((prev) => [...prev.filter((t) => t[0] !== id), [id, val]])
    setNewTagId('')
    setNewTagVal('1')
  }

  const addCap = () => {
    const id = Number(newCapId)
    if (!Number.isInteger(id) || id < 0) {
      onToast('Capability ID 须为非负整数', 'warning')
      return
    }
    if (!caps.includes(id)) setCaps((prev) => [...prev, id])
    setNewCapId('')
  }

  const handleSave = async () => {
    setSaving(true)
    try {
      await onSave(
        member.id,
        {
          name: nameDraft.trim(),
          ipAssignments: ips,
          authenticationExpiryTime: expiryMs,
          tags,
          capabilities: caps,
        },
        `已保存「${nameDraft.trim() || member.id}」的修改`,
      )
    } finally {
      setSaving(false)
    }
  }

  const handleExpiryPreset = (hours: number) => {
    const next = hours === 0 ? 0 : Date.now() + hours * 3600 * 1000
    setExpiryMs(next)
  }

  const expiryText = formatExpiry(expiryMs)
  const latCol = latencyColorVar(member.latency)

  return (
    <div className="p-4 space-y-4 text-xs">
      {/* Header */}
      <div className="flex items-start justify-between gap-2 pb-3 border-b border-[var(--border)]">
        <div className="min-w-0">
          <div className="text-sm font-semibold truncate">
            {isNamed(member) ? member.name : '未命名设备'}
          </div>
          <div className="font-mono text-[var(--muted-foreground)] mt-0.5 flex items-center gap-1.5">
            <span>{member.id}</span>
            <button
              type="button"
              onClick={async () => {
                const ok = await copyText(member.id)
                onToast(ok ? `已复制 Node ID：${member.id}` : '复制失败', ok ? 'success' : 'error')
              }}
              className="text-[var(--link)] hover:underline"
            >
              复制
            </button>
          </div>
        </div>
        <span className={`${member.authorized ? 'badge-success' : 'badge-warning'} px-2 py-0.5 rounded-full shrink-0`}>
          {member.authorized ? '已授权' : '待审批'}
        </span>
      </div>

      {/* Rename */}
      <div>
        <label htmlFor={`insp-name-${member.id}`} className="block text-[var(--muted-foreground)] mb-1">
          备注名称
        </label>
        <input
          id={`insp-name-${member.id}`}
          type="text"
          value={nameDraft}
          onChange={(e) => setNameDraft(e.target.value)}
          placeholder="点击设置设备名称"
          className="zt-input w-full h-8 px-2.5"
        />
      </div>

      {/* Multi-IP Chips */}
      <div>
        <div className="flex items-center justify-between mb-1.5">
          <span className="text-[var(--muted-foreground)]">多 IP 地址分配</span>
          <button
            type="button"
            onClick={() => addIp(suggestedIp)}
            className="text-[var(--link)] hover:underline font-mono"
          >
            + 建议 {suggestedIp}
          </button>
        </div>
        <div className="flex flex-wrap gap-1.5 mb-2">
          {ips.length > 0 ? (
            ips.map((ip, idx) => (
              <span
                key={`${ip}-${idx}`}
                className="inline-flex items-center gap-1 px-2 py-1 rounded-md font-mono surface-subtle border border-[var(--border)]"
              >
                <span>{ip}</span>
                <button
                  type="button"
                  onClick={() => setIps((prev) => prev.filter((_, i) => i !== idx))}
                  aria-label={`移除 ${ip}`}
                  className="text-[var(--muted-foreground)] hover:text-[var(--error)]"
                >
                  ×
                </button>
              </span>
            ))
          ) : (
            <span className="text-[var(--muted-foreground)]">暂无固定 IP（保存后可由控制器自动分配）</span>
          )}
        </div>
        <div className="flex gap-1.5">
          <input
            type="text"
            value={newIp}
            onChange={(e) => {
              setNewIp(e.target.value)
              if (ipErr) setIpErr('')
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter') {
                e.preventDefault()
                addIp()
              }
            }}
            placeholder="新增 IPv4 或 IPv6…"
            className="zt-input flex-1 min-w-0 h-8 px-2.5 font-mono"
          />
          <button type="button" onClick={() => addIp()} className="zt-btn-outline h-8 px-2.5 shrink-0">
            添加
          </button>
        </div>
        {ipErr && (
          <div role="alert" className="text-xs text-[var(--error)] mt-1">
            {ipErr}
          </div>
        )}
      </div>

      {/* Temporary Auth Expiry */}
      <div>
        <div className="flex items-center justify-between mb-1.5">
          <span className="text-[var(--muted-foreground)]">限时授权期限</span>
          <span className="font-mono text-[var(--primary)]">{expiryText}</span>
        </div>
        <div className="flex flex-wrap gap-1.5">
          {[
            { h: 0, label: '永久' },
            { h: 1, label: '1h' },
            { h: 4, label: '4h' },
            { h: 24, label: '24h' },
            { h: 168, label: '7d' },
          ].map((p) => {
            const active = p.h === 0 && expiryMs === 0
            return (
              <button
                key={p.h}
                type="button"
                onClick={() => handleExpiryPreset(p.h)}
                className={`px-2 py-1 rounded-md border text-xs font-medium ${
                  active
                    ? 'badge-primary'
                    : 'border-[var(--border)] hover:border-[var(--primary)] bg-[var(--card)]'
                }`}
              >
                {p.label}
              </button>
            )
          })}
        </div>
        {expiryMs > 0 && (
          <div className="text-[var(--muted-foreground)] font-mono mt-1">
            到期：{new Date(expiryMs).toLocaleString()}
          </div>
        )}
      </div>

      {/* Immediate Switches */}
      <div className="space-y-2.5 py-2.5 border-y border-[var(--card-border)]">
        <div className="flex items-center justify-between">
          <span>已授权入网</span>
          <Switch
            checked={member.authorized}
            ariaLabel="切换授权状态"
            onChange={() =>
              onSave(
                member.id,
                { authorized: !member.authorized },
                `${member.authorized ? '已撤销' : '已授权'} ${displayName(member)}`,
              )
            }
          />
        </div>
        <div className="flex items-center justify-between">
          <span>允许以太网桥接</span>
          <Switch
            checked={member.bridge}
            ariaLabel="切换以太网桥接"
            onChange={() =>
              onSave(member.id, { bridge: !member.bridge }, `已${member.bridge ? '关闭' : '开启'}桥接模式`)
            }
          />
        </div>
        <div className="flex items-center justify-between">
          <span>禁用自动 IP 分配</span>
          <Switch
            checked={!member.autoAssign}
            ariaLabel="切换禁用自动 IP 分配"
            onChange={() =>
              onSave(
                member.id,
                { autoAssign: !member.autoAssign },
                `已${member.autoAssign ? '禁用' : '启用'}自动 IP 分配`,
              )
            }
          />
        </div>
      </div>

      {/* Tags & Capabilities */}
      <div className="space-y-2">
        <div className="text-[var(--muted-foreground)]">成员 Tags（[id, value]）与 Capabilities</div>
        <div className="flex flex-wrap gap-1.5">
          {tags.map(([id, val], idx) => (
            <span
              key={`tag-${id}-${idx}`}
              className="badge-muted inline-flex items-center gap-1 px-2 py-0.5 rounded-full font-mono"
            >
              <span>
                {id}={val}
              </span>
              <button
                type="button"
                onClick={() => setTags((prev) => prev.filter((_, i) => i !== idx))}
                aria-label={`删除标签 ${id}`}
                className="hover:text-[var(--error)]"
              >
                ×
              </button>
            </span>
          ))}
          {caps.map((id) => (
            <span
              key={`cap-${id}`}
              className="badge-accent inline-flex items-center gap-1 px-2 py-0.5 rounded-full font-mono"
            >
              <span>cap:{id}</span>
              <button
                type="button"
                onClick={() => setCaps((prev) => prev.filter((x) => x !== id))}
                aria-label={`删除能力 ${id}`}
                className="hover:text-[var(--error)]"
              >
                ×
              </button>
            </span>
          ))}
          {tags.length === 0 && caps.length === 0 && (
            <span className="text-[var(--muted-foreground)]">未配置成员标签或能力</span>
          )}
        </div>
        <div className="flex gap-1.5">
          <input
            type="number"
            min={0}
            value={newTagId}
            onChange={(e) => setNewTagId(e.target.value)}
            placeholder="Tag ID"
            className="zt-input w-20 h-8 px-2 font-mono"
          />
          <input
            type="number"
            min={0}
            value={newTagVal}
            onChange={(e) => setNewTagVal(e.target.value)}
            placeholder="值"
            className="zt-input w-16 h-8 px-2 font-mono"
          />
          <button type="button" onClick={addTag} className="zt-btn-outline h-8 px-2.5 shrink-0">
            加标签
          </button>
        </div>
        <div className="flex gap-1.5">
          <input
            type="number"
            min={0}
            value={newCapId}
            onChange={(e) => setNewCapId(e.target.value)}
            placeholder="Capability ID"
            className="zt-input flex-1 min-w-0 h-8 px-2 font-mono"
          />
          <button type="button" onClick={addCap} className="zt-btn-outline h-8 px-2.5 shrink-0">
            加能力
          </button>
        </div>
      </div>

      {/* Live Connection Diagnostics */}
      <div className="p-3 rounded-xl surface-subtle border border-[var(--card-border)] space-y-1.5">
        <div className="font-medium flex items-center justify-between">
          <span>实时连接诊断</span>
          <span className="font-mono tabular-nums" style={{ color: latCol }}>
            {member.latency != null ? `${member.latency} ms` : '离线'}
          </span>
        </div>
        <div className="flex justify-between gap-2 text-[var(--muted-foreground)]">
          <span>路径模式</span>
          <span className="text-[var(--foreground)]">
            {isCtl
              ? '本机控制器'
              : member.status === 'online'
                ? member.isBonded
                  ? `UDP Bond (${member.activePathCount} 链路)`
                  : 'UDP 直连'
                : member.status === 'relay'
                  ? '中继转发'
                  : '无活跃路径'}
          </span>
        </div>
        <div className="flex justify-between gap-2 text-[var(--muted-foreground)]">
          <span>首选路径</span>
          <span className="font-mono text-[var(--foreground)] truncate">
            {member.preferredPath || '—'}
          </span>
        </div>
        <div className="flex justify-between gap-2 text-[var(--muted-foreground)]">
          <span>客户端版本</span>
          <span className="font-mono text-[var(--foreground)]">{member.version || '—'}</span>
        </div>
        <div className="flex justify-between gap-2 text-[var(--muted-foreground)]">
          <span>最近活跃</span>
          <span className="text-[var(--foreground)]">{timeAgo(member.lastSeen)}</span>
        </div>
        {member.lastAuthorizedTime > 0 && (
          <div className="flex justify-between gap-2 text-[var(--muted-foreground)]">
            <span>最近授权</span>
            <span className="font-mono text-[var(--foreground)]">
              {new Date(member.lastAuthorizedTime).toLocaleDateString()}
            </span>
          </div>
        )}
        {member.identity && (
          <details className="pt-1">
            <summary className="cursor-pointer text-[var(--link)] hover:underline">
              核验节点公钥 Identity
            </summary>
            <div className="mt-1.5 p-2 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono break-all text-[var(--muted-foreground)]">
              {member.identity}
            </div>
            <button
              type="button"
              onClick={async () => {
                const ok = await copyText(member.identity)
                onToast(ok ? '已复制节点 Identity 公钥' : '复制失败', ok ? 'success' : 'error')
              }}
              className="mt-1 text-[var(--link)] hover:underline"
            >
              复制完整公钥
            </button>
          </details>
        )}
      </div>

      {/* Actions */}
      <div className="flex items-center gap-2 pt-1">
        <button
          type="button"
          disabled={saving}
          onClick={handleSave}
          className="zt-btn-primary flex-1 h-9"
        >
          {saving ? '保存中…' : '保存修改'}
        </button>
        <button
          type="button"
          disabled={isCtl}
          title={isCtl ? '控制器节点受保护' : '移除该成员'}
          onClick={async () => {
            if (!window.confirm(`确定移除终端「${displayName(member)}」？此操作不可撤销。`)) return
            await onDelete(member.id)
          }}
          className="h-9 px-3 rounded-lg badge-error font-medium disabled:opacity-40 disabled:cursor-not-allowed"
        >
          移除
        </button>
      </div>
    </div>
  )
}
