import React, { useEffect, useMemo, useState } from 'react'
import {
  ControllerStatus,
  HostNetwork,
  MetricsResult,
  MoonInfo,
  NodeStatus,
  PeerDetail,
  copyText,
  deorbitMoon,
  fetchBondShow,
  fetchHostNetworks,
  fetchMetrics,
  fetchMoons,
  fetchNodeStatus,
  fetchPeerList,
  isValidNodeId,
  isValidNwid,
  joinHostNetwork,
  leaveHostNetwork,
  orbitMoon,
  rotateBond,
} from '../lib'
import {
  NativeDialog,
  RefreshIcon,
  Switch,
  TabList,
  ToastKind,
  latencyColorVar,
  parseApiError,
} from './ui'

type RoleTab = 'ALL' | 'LEAF' | 'MOON' | 'PLANET'

export function NodeView({
  controller,
  onToast,
}: {
  controller: ControllerStatus
  onToast: (text: string, kind?: ToastKind) => void
}) {
  const [node, setNode] = useState<NodeStatus | null>(null)
  const [moons, setMoons] = useState<MoonInfo[]>([])
  const [hostNets, setHostNets] = useState<HostNetwork[]>([])
  const [peers, setPeers] = useState<PeerDetail[]>([])
  const [metrics, setMetrics] = useState<MetricsResult | null>(null)
  const [loading, setLoading] = useState(false)
  const [err, setErr] = useState('')

  // Forms
  const [moonId, setMoonId] = useState('')
  const [moonSeed, setMoonSeed] = useState('')
  const [joinNwid, setJoinNwid] = useState('')
  const [busyAction, setBusyAction] = useState(false)

  // Peer filter state
  const [roleTab, setRoleTab] = useState<RoleTab>('ALL')
  const [relayOnly, setRelayOnly] = useState(false)
  const [peerSearch, setPeerSearch] = useState('')

  // Bond detail modal
  const [bondPeer, setBondPeer] = useState<string | null>(null)
  const [bondData, setBondData] = useState<Record<string, unknown> | null>(null)
  const [bondErr, setBondErr] = useState('')

  const loadAll = async () => {
    setLoading(true)
    setErr('')
    const [nsRes, mRes, hnRes, pRes, metRes] = await Promise.allSettled([
      fetchNodeStatus(),
      fetchMoons(),
      fetchHostNetworks(),
      fetchPeerList(),
      fetchMetrics(),
    ])
    if (nsRes.status === 'fulfilled') setNode(nsRes.value)
    else setErr(parseApiError(nsRes.reason))
    if (mRes.status === 'fulfilled') setMoons(mRes.value)
    if (hnRes.status === 'fulfilled') setHostNets(hnRes.value)
    if (pRes.status === 'fulfilled') setPeers(pRes.value)
    if (metRes.status === 'fulfilled') setMetrics(metRes.value)
    else {
      setMetrics({
        available: false,
        note: `读取 /metrics 失败：${parseApiError(metRes.reason)}`,
        scalars: {},
        totals: {},
      })
    }
    setLoading(false)
  }

  useEffect(() => {
    loadAll()
  }, [])

  const filteredPeers = useMemo(() => {
    const q = peerSearch.trim().toLowerCase()
    return peers
      .filter((p) => {
        if (roleTab !== 'ALL' && p.role !== roleTab) return false
        if (relayOnly && !p.tunneled && p.status !== 'relay') return false
        if (
          q &&
          !p.address.toLowerCase().includes(q) &&
          !p.paths.some((x) => x.address.toLowerCase().includes(q))
        ) {
          return false
        }
        return true
      })
      .sort((a, b) => {
        const ra = a.role === 'PLANET' ? 0 : a.role === 'MOON' ? 1 : 2
        const rb = b.role === 'PLANET' ? 0 : b.role === 'MOON' ? 1 : 2
        if (ra !== rb) return ra - rb
        return (a.latency >= 0 ? a.latency : 99999) - (b.latency >= 0 ? b.latency : 99999)
      })
  }, [peers, roleTab, relayOnly, peerSearch])

  const handleOrbit = async (e: React.FormEvent) => {
    e.preventDefault()
    const wid = moonId.trim().toLowerCase()
    if (!isValidNodeId(wid)) {
      onToast('World ID 须为 10 位十六进制字符', 'error')
      return
    }
    const sd = moonSeed.trim().toLowerCase()
    if (sd && !isValidNodeId(sd)) {
      onToast('Seed 须为 10 位十六进制字符', 'error')
      return
    }
    setBusyAction(true)
    try {
      await orbitMoon(wid, sd || wid)
      setMoonId('')
      setMoonSeed('')
      onToast(`已挂载 Moon ${wid}`, 'success')
      await loadAll()
    } catch (ex) {
      onToast(`Orbit 失败：${parseApiError(ex)}`, 'error')
    } finally {
      setBusyAction(false)
    }
  }

  const handleDeorbit = async (id: string) => {
    if (!window.confirm(`确定卸载 Moon ${id}？`)) return
    setBusyAction(true)
    try {
      await deorbitMoon(id)
      onToast(`已卸载 Moon ${id}`, 'warning')
      await loadAll()
    } catch (ex) {
      onToast(`Deorbit 失败：${parseApiError(ex)}`, 'error')
    } finally {
      setBusyAction(false)
    }
  }

  const handleJoinHost = async (e: React.FormEvent) => {
    e.preventDefault()
    const nwid = joinNwid.trim().toLowerCase()
    if (!isValidNwid(nwid)) {
      onToast('请输入 16 位十六进制 Network ID', 'error')
      return
    }
    setBusyAction(true)
    try {
      await joinHostNetwork(nwid, { allowManaged: true })
      setJoinNwid('')
      onToast(`宿主机已申请加入网络 ${nwid}`, 'success')
      await loadAll()
    } catch (ex) {
      onToast(`加入失败：${parseApiError(ex)}`, 'error')
    } finally {
      setBusyAction(false)
    }
  }

  const handleToggleHostFlag = async (
    h: HostNetwork,
    flag: 'allowManaged' | 'allowGlobal' | 'allowDefault' | 'allowDNS',
  ) => {
    try {
      await joinHostNetwork(h.id, { [flag]: !h[flag] })
      onToast(`已切换 ${flag}`, 'success')
      setHostNets(await fetchHostNetworks())
    } catch (ex) {
      onToast(`更新失败：${parseApiError(ex)}`, 'error')
    }
  }

  const handleLeaveHost = async (id: string) => {
    if (!window.confirm(`确定让宿主机退出网络 ${id}？`)) return
    try {
      await leaveHostNetwork(id)
      onToast(`宿主机已退出网络 ${id}`, 'warning')
      setHostNets(await fetchHostNetworks())
    } catch (ex) {
      onToast(`退出失败：${parseApiError(ex)}`, 'error')
    }
  }

  const handleShowBond = async (addr: string) => {
    setBondPeer(addr)
    setBondData(null)
    setBondErr('')
    try {
      setBondData(await fetchBondShow(addr))
    } catch (ex) {
      setBondErr(parseApiError(ex))
    }
  }

  const handleRotateBond = async (addr: string) => {
    try {
      await rotateBond(addr)
      onToast(`已触发 Peer ${addr} 主链路切换`, 'success')
      if (bondPeer === addr) {
        setBondData(await fetchBondShow(addr).catch(() => null))
      }
      setPeers(await fetchPeerList())
    } catch (ex) {
      onToast(`切换失败：${parseApiError(ex)}`, 'error')
    }
  }

  const metricCards = metrics?.available
    ? [
        {
          label: '托管网络数',
          key: 'controller_network_count',
          value: metrics.scalars.controller_network_count ?? metrics.scalars.zt_num_networks ?? 0,
        },
        {
          label: '纳管成员总数',
          key: 'controller_member_count',
          value: metrics.scalars.controller_member_count ?? 0,
        },
        {
          label: '数据包累计 (zt_packet)',
          key: 'zt_packet',
          value: Math.round(metrics.totals.zt_packet ?? 0),
        },
        {
          label: '包错误累计 (zt_packet_error)',
          key: 'zt_packet_error',
          value: Math.round(metrics.totals.zt_packet_error ?? 0),
        },
      ]
    : []

  return (
    <div className="space-y-4">
      {err && (
        <div role="alert" className="badge-error rounded-xl px-3.5 py-2.5 text-xs">
          读取本机节点信息失败：{err}
        </div>
      )}

      {/* Host Status Card */}
      <div className="bg-[var(--card)] border border-[var(--border)] rounded-xl p-4">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
          <div className="flex items-center gap-2.5 flex-wrap">
            <span
              className="w-2.5 h-2.5 rounded-full"
              style={{ background: node?.online ? 'var(--success)' : 'var(--muted-foreground)' }}
            />
            <h2 className="text-sm font-semibold">本机节点与控制器健康度</h2>
            <span className={`${node?.online ? 'badge-success' : 'badge-muted'} px-2 py-0.5 rounded-full text-xs`}>
              {node?.online ? 'ONLINE' : loading ? '检测中' : 'OFFLINE'}
            </span>
          </div>
          <div className="flex items-center gap-2">
            <span className="hidden sm:inline text-xs text-[var(--muted-foreground)] font-mono">
              /status · /health
            </span>
            <button
              type="button"
              onClick={loadAll}
              disabled={loading}
              className="zt-btn-outline inline-flex items-center gap-1.5 h-8 px-2.5"
            >
              <RefreshIcon />
              <span>刷新</span>
            </button>
          </div>
        </div>

        <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3 text-xs">
          <button
            type="button"
            onClick={async () => {
              const addr = node?.address || controller.address
              if (!addr) return
              const ok = await copyText(addr)
              onToast(ok ? `已复制 Node ID：${addr}` : '复制失败', ok ? 'success' : 'error')
            }}
            className="p-3 rounded-lg surface-subtle border border-[var(--card-border)] text-left hover:border-[var(--primary)] transition-colors"
          >
            <div className="text-[var(--muted-foreground)]">Node ID（点击复制）</div>
            <div className="font-mono font-medium mt-1 truncate">
              {node?.address || controller.address || '—'}
            </div>
          </button>
          <div className="p-3 rounded-lg surface-subtle border border-[var(--card-border)]">
            <div className="text-[var(--muted-foreground)]">ZeroTier 版本</div>
            <div className="font-mono font-medium mt-1">{node?.version || controller.nodeVersion || '—'}</div>
          </div>
          <div className="p-3 rounded-lg surface-subtle border border-[var(--card-border)]">
            <div className="text-[var(--muted-foreground)]">TCP Fallback</div>
            <div
              className="font-medium mt-1"
              style={{ color: node?.tcpFallbackActive ? 'var(--warning)' : 'var(--success)' }}
            >
              {node ? (node.tcpFallbackActive ? '已触发 (受限网络)' : '未触发 (UDP 正常)') : '—'}
            </div>
          </div>
          <div className="p-3 rounded-lg surface-subtle border border-[var(--card-border)]">
            <div className="text-[var(--muted-foreground)]">Planet World ID</div>
            <div className="font-mono font-medium mt-1 truncate">
              {String(node?.planetWorldId ?? '—')}
            </div>
          </div>
          <div className="p-3 rounded-lg surface-subtle border border-[var(--card-border)]">
            <div className="text-[var(--muted-foreground)]">控制器 API</div>
            <div className="font-mono font-medium mt-1">
              {controller.apiVersion ? `v${controller.apiVersion}` : '—'}
            </div>
          </div>
          <div className="p-3 rounded-lg surface-subtle border border-[var(--card-border)]">
            <div className="text-[var(--muted-foreground)]">控制器数据库</div>
            <div
              className="font-medium mt-1"
              style={{ color: controller.databaseReady ? 'var(--success)' : 'var(--warning)' }}
            >
              {controller.databaseReady ? '已就绪 (Ready)' : '未就绪'}
            </div>
          </div>
        </div>
      </div>

      {/* Prometheus Metrics */}
      <div className="bg-[var(--card)] border border-[var(--border)] rounded-xl p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold">Prometheus 核心指标</h2>
            <p className="text-xs text-[var(--muted-foreground)] mt-0.5">
              读取自 <span className="font-mono">/metrics</span>，未启用时自动展示{' '}
              <span className="font-mono">local.conf</span> 引导。
            </p>
          </div>
          {metrics && (
            <span className={`${metrics.available ? 'badge-success' : 'badge-warning'} px-2 py-0.5 rounded-full text-xs`}>
              {metrics.available ? '已启用' : '未开启'}
            </span>
          )}
        </div>

        {!metrics ? (
          <div className="text-xs text-[var(--muted-foreground)] py-3">检测 Metrics 端点中…</div>
        ) : !metrics.available ? (
          <div className="p-4 rounded-xl surface-subtle border border-[var(--border)] space-y-2 text-xs">
            <p className="text-[var(--muted-foreground)]">{metrics.note}</p>
            <pre className="p-2.5 rounded-lg bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--code-foreground)] overflow-x-auto">
              {'{ "settings": { "enableMetrics": true, "primaryPort": 9993 } }'}
            </pre>
          </div>
        ) : (
          <div className="space-y-3">
            <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
              {metricCards.map((c) => (
                <div
                  key={c.key}
                  className="p-3 rounded-xl surface-subtle border border-[var(--card-border)]"
                >
                  <div className="text-[var(--muted-foreground)]">{c.label}</div>
                  <div className="text-xl font-semibold font-mono tabular-nums mt-1">
                    {c.value.toLocaleString()}
                  </div>
                  <div className="text-[var(--muted-foreground)] font-mono mt-0.5 truncate">
                    {c.key}
                  </div>
                </div>
              ))}
            </div>
            {metrics.raw && (
              <details className="text-xs">
                <summary className="cursor-pointer text-[var(--link)] hover:underline">
                  展开原始 Prometheus 文本
                </summary>
                <pre className="mt-2 p-3 rounded-xl bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--code-foreground)] overflow-auto max-h-56">
                  {metrics.raw}
                </pre>
              </details>
            )}
          </div>
        )}
      </div>

      {/* Moons & Host Networks */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="bg-[var(--card)] border border-[var(--border)] rounded-xl p-4 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold">Moon 卫星节点</h2>
              <p className="text-xs text-[var(--muted-foreground)] mt-0.5">
                对应 <span className="font-mono">/moon</span> · 一键 orbit / deorbit
              </p>
            </div>
            <span className="badge-muted px-2 py-0.5 rounded-full text-xs font-mono tabular-nums">
              {moons.length} 个
            </span>
          </div>

          <form onSubmit={handleOrbit} className="flex flex-wrap gap-2">
            <input
              value={moonId}
              onChange={(e) => setMoonId(e.target.value)}
              placeholder="World ID (10位hex)"
              maxLength={10}
              className="zt-input flex-1 min-w-[140px] h-8 px-2.5 font-mono"
            />
            <input
              value={moonSeed}
              onChange={(e) => setMoonSeed(e.target.value)}
              placeholder="Seed (可选)"
              maxLength={10}
              className="zt-input w-28 h-8 px-2.5 font-mono"
            />
            <button type="submit" disabled={busyAction} className="zt-btn-primary h-8 px-3">
              Orbit
            </button>
          </form>

          <div className="space-y-2">
            {moons.length === 0 ? (
              <div className="text-xs text-[var(--muted-foreground)] py-4 text-center">
                尚未挂载自定义 Moon。
              </div>
            ) : (
              moons.map((m) => {
                const ep = m.roots?.[0]?.stableEndpoints?.join(', ') || '—'
                return (
                  <div
                    key={m.id}
                    className="p-2.5 rounded-lg surface-subtle border border-[var(--card-border)] flex items-center justify-between gap-2 text-xs"
                  >
                    <div className="min-w-0">
                      <div className="font-mono font-medium flex items-center gap-2 flex-wrap">
                        <span>{m.id}</span>
                        <span
                          className={`${m.waiting ? 'badge-warning' : 'badge-success'} px-1.5 py-0.5 rounded`}
                        >
                          {m.waiting ? 'WAITING' : 'ORBITED'}
                        </span>
                      </div>
                      <div className="text-[var(--muted-foreground)] font-mono truncate mt-0.5">
                        {m.roots?.length || 0} root · {ep}
                      </div>
                    </div>
                    <button
                      type="button"
                      disabled={busyAction}
                      onClick={() => handleDeorbit(m.id)}
                      className="zt-btn-outline px-2.5 py-1 hover:border-[var(--error)] shrink-0"
                    >
                      Deorbit
                    </button>
                  </div>
                )
              })
            )}
          </div>
        </div>

        <div className="bg-[var(--card)] border border-[var(--border)] rounded-xl p-4 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold">宿主机已加入网络</h2>
              <p className="text-xs text-[var(--muted-foreground)] mt-0.5">
                对应 <span className="font-mono">/host/network</span> 客户端视角
              </p>
            </div>
            <span className="badge-muted px-2 py-0.5 rounded-full text-xs font-mono tabular-nums">
              {hostNets.length} 个
            </span>
          </div>

          <form onSubmit={handleJoinHost} className="flex gap-2">
            <input
              value={joinNwid}
              onChange={(e) => setJoinNwid(e.target.value)}
              placeholder="输入 16 位 Network ID 加入"
              maxLength={16}
              className="zt-input flex-1 min-w-0 h-8 px-2.5 font-mono"
            />
            <button type="submit" disabled={busyAction} className="zt-btn-primary h-8 px-3 shrink-0">
              加入网络
            </button>
          </form>

          <div className="space-y-2">
            {hostNets.length === 0 ? (
              <div className="text-xs text-[var(--muted-foreground)] py-4 text-center">
                宿主机未加入任何网络。
              </div>
            ) : (
              hostNets.map((h) => (
                <div
                  key={h.id}
                  className="p-2.5 rounded-lg surface-subtle border border-[var(--card-border)] space-y-2 text-xs"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="font-medium truncate">
                        {h.name || '未命名网络'}{' '}
                        <span className="font-mono text-[var(--muted-foreground)]">
                          ({h.portDeviceName})
                        </span>
                      </div>
                      <div className="font-mono text-[var(--muted-foreground)] truncate mt-0.5">
                        {h.id} · {h.assignedAddresses.join(', ') || '分配中'}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => handleLeaveHost(h.id)}
                      className="px-2.5 py-1 rounded-lg badge-error shrink-0"
                    >
                      退出
                    </button>
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {(['allowManaged', 'allowGlobal', 'allowDefault', 'allowDNS'] as const).map(
                      (flag) => (
                        <button
                          key={flag}
                          type="button"
                          onClick={() => handleToggleHostFlag(h, flag)}
                          className={`px-2 py-0.5 rounded border text-xs font-mono ${
                            h[flag]
                              ? 'badge-primary'
                              : 'border-[var(--border)] text-[var(--muted-foreground)]'
                          }`}
                        >
                          {flag.replace('allow', '')}: {h[flag] ? 'ON' : 'OFF'}
                        </button>
                      ),
                    )}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Peer Topology Table */}
      <div className="bg-[var(--card)] border border-[var(--border)] rounded-xl overflow-hidden">
        <div className="p-4 border-b border-[var(--border)] space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold">Peer 拓扑延迟与 Bond 链路</h2>
              <p className="text-xs text-[var(--muted-foreground)] mt-0.5">
                区分 PLANET / MOON / LEAF，支持查看与切换多路径 Bond 链路。
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-3">
              <div className="inline-flex items-center gap-2 text-xs text-[var(--muted-foreground)]">
                <span>仅看中继</span>
                <Switch
                  checked={relayOnly}
                  ariaLabel="仅显示中继 Peer"
                  onChange={() => setRelayOnly((v) => !v)}
                />
              </div>
              <input
                type="search"
                value={peerSearch}
                onChange={(e) => setPeerSearch(e.target.value)}
                placeholder="筛选节点地址或 IP…"
                className="zt-input h-8 w-44 px-2.5"
              />
            </div>
          </div>

          <TabList<RoleTab>
            ariaLabel="Peer 角色筛选"
            value={roleTab}
            onChange={setRoleTab}
            tabs={[
              { id: 'ALL', label: '全部', badge: peers.length },
              {
                id: 'LEAF',
                label: 'LEAF 终端',
                badge: peers.filter((p) => p.role === 'LEAF').length,
              },
              {
                id: 'MOON',
                label: 'MOON 卫星',
                badge: peers.filter((p) => p.role === 'MOON').length,
              },
              {
                id: 'PLANET',
                label: 'PLANET 根',
                badge: peers.filter((p) => p.role === 'PLANET').length,
              },
            ]}
          />
        </div>

        <div tabIndex={0} role="region" aria-label="Peer 连接表" className="overflow-x-auto">
          <table className="data-table w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-[var(--border)] text-[var(--muted-foreground)]">
                <th scope="col" className="px-4 py-2.5 font-medium whitespace-nowrap">
                  节点地址
                </th>
                <th scope="col" className="px-4 py-2.5 font-medium whitespace-nowrap">
                  角色
                </th>
                <th scope="col" className="px-4 py-2.5 font-medium whitespace-nowrap">
                  版本
                </th>
                <th scope="col" className="px-4 py-2.5 font-medium whitespace-nowrap">
                  链路模式
                </th>
                <th scope="col" className="px-4 py-2.5 font-medium whitespace-nowrap">
                  延迟
                </th>
                <th scope="col" className="px-4 py-2.5 font-medium whitespace-nowrap">
                  活跃物理路径
                </th>
                <th scope="col" className="px-4 py-2.5 font-medium whitespace-nowrap text-right">
                  操作
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--card-border)]">
              {filteredPeers.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-8 text-center text-[var(--muted-foreground)]">
                    无匹配的对等节点。
                  </td>
                </tr>
              ) : (
                filteredPeers.map((p) => {
                  const roleBadge =
                    p.role === 'PLANET'
                      ? 'badge-accent'
                      : p.role === 'MOON'
                        ? 'badge-primary'
                        : 'badge-muted'
                  const modeBadge = p.isBonded ? (
                    <span className="badge-primary px-2 py-0.5 rounded-full whitespace-nowrap">
                      Bond ({p.activePathCount})
                    </span>
                  ) : p.tunneled || p.status === 'relay' ? (
                    <span className="badge-warning px-2 py-0.5 rounded-full whitespace-nowrap">
                      中继
                    </span>
                  ) : p.status === 'online' ? (
                    <span className="badge-success px-2 py-0.5 rounded-full whitespace-nowrap">
                      直连
                    </span>
                  ) : (
                    <span className="badge-muted px-2 py-0.5 rounded-full whitespace-nowrap">
                      离线
                    </span>
                  )
                  const barW =
                    p.latency >= 0 ? Math.min(100, Math.max(8, Math.round(p.latency / 1.8))) : 0
                  return (
                    <tr key={p.address} className="row-hover">
                      <td className="px-4 py-2.5 font-mono font-medium whitespace-nowrap">
                        <button
                          type="button"
                          onClick={async () => {
                            const ok = await copyText(p.address)
                            onToast(
                              ok ? `已复制 Peer 地址：${p.address}` : '复制失败',
                              ok ? 'success' : 'error',
                            )
                          }}
                          className="hover:text-[var(--link)]"
                        >
                          {p.address}
                        </button>
                      </td>
                      <td className="px-4 py-2.5">
                        <span className={`${roleBadge} px-2 py-0.5 rounded-full font-mono`}>
                          {p.role}
                        </span>
                      </td>
                      <td className="px-4 py-2.5 font-mono text-[var(--muted-foreground)] whitespace-nowrap">
                        {p.version || '—'}
                      </td>
                      <td className="px-4 py-2.5">{modeBadge}</td>
                      <td className="px-4 py-2.5 whitespace-nowrap">
                        {p.latency >= 0 ? (
                          <div className="flex items-center gap-2">
                            <div className="w-16 h-1.5 rounded-full surface-subtle overflow-hidden">
                              <div
                                className="h-full rounded-full"
                                style={{
                                  width: `${barW}%`,
                                  background: latencyColorVar(p.latency),
                                }}
                              />
                            </div>
                            <span className="font-mono tabular-nums">{p.latency}ms</span>
                          </div>
                        ) : (
                          <span className="text-[var(--muted-foreground)]">—</span>
                        )}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-[var(--muted-foreground)] whitespace-nowrap">
                        {p.preferredPath || '—'}
                      </td>
                      <td className="px-4 py-2.5 text-right whitespace-nowrap">
                        {p.isBonded ? (
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              type="button"
                              onClick={() => handleShowBond(p.address)}
                              className="zt-btn-outline px-2 py-1"
                            >
                              详情
                            </button>
                            <button
                              type="button"
                              onClick={() => handleRotateBond(p.address)}
                              className="zt-btn-outline px-2.5 py-1"
                            >
                              切换主链路
                            </button>
                          </div>
                        ) : (
                          <span className="text-[var(--muted-foreground)]">—</span>
                        )}
                      </td>
                    </tr>
                  )
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Bond Details Dialog */}
      <NativeDialog
        open={!!bondPeer}
        title={`Bond 链路详情 · ${bondPeer || ''}`}
        onClose={() => setBondPeer(null)}
        maxWidthClass="w-[min(94vw,540px)]"
      >
        <div className="p-4 space-y-3 text-xs">
          {bondErr ? (
            <div role="alert" className="badge-error px-3 py-2 rounded-lg">
              {bondErr}
            </div>
          ) : !bondData ? (
            <div className="text-[var(--muted-foreground)] py-4 text-center">加载中…</div>
          ) : (
            <pre className="p-3 rounded-xl bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--code-foreground)] overflow-auto max-h-80">
              {JSON.stringify(bondData, null, 2)}
            </pre>
          )}
          {bondPeer && (
            <div className="flex justify-end">
              <button
                type="button"
                onClick={() => handleRotateBond(bondPeer)}
                className="zt-btn-primary h-8 px-3"
              >
                切换主链路 (rotate)
              </button>
            </div>
          )}
        </div>
      </NativeDialog>
    </div>
  )
}
