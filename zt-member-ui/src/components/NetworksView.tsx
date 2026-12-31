import React, { useState } from 'react'
import {
  Member,
  Network,
  V4Mode,
  copyText,
  countByNetwork,
  ipPoolCapacity,
  newNetworkDraft,
} from '../lib'
import { NativeDialog, PlusIcon, Switch, TabList, ToastKind } from './ui'

const FLOW_TEMPLATES: {
  id: string
  label: string
  desc: string
  rules: Record<string, unknown>[]
}[] = [
  {
    id: 'accept_all',
    label: '放行全部 (默认)',
    desc: '允许所有二层/三层流量互通',
    rules: [{ type: 'ACTION_ACCEPT' }],
  },
  {
    id: 'rfc1918_only',
    label: '仅内网 IPv4 互通',
    desc: '放行常见私网网段与 ARP，丢弃其余流量',
    rules: [
      { type: 'MATCH_ETHERTYPE', etherType: 2054 },
      { type: 'ACTION_ACCEPT' },
      { type: 'MATCH_ETHERTYPE', etherType: 2048 },
      { type: 'MATCH_IP_DEST', ip: '10.0.0.0/8' },
      { type: 'ACTION_ACCEPT' },
      { type: 'MATCH_IP_DEST', ip: '192.168.0.0/16' },
      { type: 'ACTION_ACCEPT' },
      { type: 'ACTION_DROP' },
    ],
  },
  {
    id: 'isolate',
    label: '终端隔离 (仅核心组可访)',
    desc: '基于 Tag ID 1 位掩码隔离访客节点',
    rules: [
      { type: 'MATCH_ETHERTYPE', etherType: 2054 },
      { type: 'ACTION_ACCEPT' },
      { type: 'MATCH_TAGS_BITWISE_AND', id: 1, value: 1 },
      { type: 'ACTION_ACCEPT' },
      { type: 'ACTION_DROP' },
    ],
  },
  {
    id: 'ssh_http',
    label: '仅开放 SSH / HTTP / HTTPS',
    desc: '放行 ARP、ICMP 与 TCP 22 / 80 / 443',
    rules: [
      { type: 'MATCH_ETHERTYPE', etherType: 2054 },
      { type: 'ACTION_ACCEPT' },
      { type: 'MATCH_IP_PROTOCOL', ipProtocol: 1 },
      { type: 'ACTION_ACCEPT' },
      { type: 'MATCH_IP_PROTOCOL', ipProtocol: 6 },
      { type: 'MATCH_IP_DEST_PORT_RANGE', start: 22, end: 22 },
      { type: 'ACTION_ACCEPT' },
      { type: 'MATCH_IP_DEST_PORT_RANGE', start: 80, end: 443 },
      { type: 'ACTION_ACCEPT' },
      { type: 'ACTION_DROP' },
    ],
  },
]

interface NetworksViewProps {
  networks: Network[]
  membersByNetwork: Record<string, Member[]>
  loading: boolean
  onSelectMembers: (nwid: string) => void
  onCreateNetwork: (draft: Network) => Promise<string | null>
  onSaveNetwork: (nwid: string, next: Network, opts?: { includeRules?: boolean }) => Promise<boolean>
  onDeleteNetwork: (nwid: string) => Promise<boolean>
  onToast: (text: string, kind?: ToastKind) => void
}

type CfgTab = 'basic' | 'ip' | 'advanced' | 'rules'

export function NetworksView({
  networks,
  membersByNetwork,
  loading,
  onSelectMembers,
  onCreateNetwork,
  onSaveNetwork,
  onDeleteNetwork,
  onToast,
}: NetworksViewProps) {
  const [newOpen, setNewOpen] = useState(false)
  const [newName, setNewName] = useState('')
  const [newPrivate, setNewPrivate] = useState(true)
  const [newCidr, setNewCidr] = useState('10.147.20.0/24')
  const [creating, setCreating] = useState(false)

  const [editingId, setEditingId] = useState<string | null>(null)
  const [cfgTab, setCfgTab] = useState<CfgTab>('basic')
  const [draft, setDraft] = useState<Network | null>(null)
  const [relaysText, setRelaysText] = useState('')
  const [authTokensText, setAuthTokensText] = useState('')
  const [rulesText, setRulesText] = useState('[]')
  const [tagsText, setTagsText] = useState('[]')
  const [capsText, setCapsText] = useState('[]')
  const [rulesDirty, setRulesDirty] = useState(false)
  const [cfgErr, setCfgErr] = useState('')
  const [savingCfg, setSavingCfg] = useState(false)

  const openConfig = (net: Network) => {
    const cloned = JSON.parse(JSON.stringify(net)) as Network
    setEditingId(net.id)
    setCfgTab('basic')
    setDraft(cloned)
    setRelaysText(
      cloned.relays
        .map((r) => (typeof r === 'string' ? r : JSON.stringify(r)))
        .join('\n'),
    )
    setAuthTokensText(cloned.authTokens ? JSON.stringify(cloned.authTokens, null, 2) : '')
    setRulesText(JSON.stringify(cloned.rules || [], null, 2))
    setTagsText(JSON.stringify(cloned.tags || [], null, 2))
    setCapsText(JSON.stringify(cloned.capabilities || [], null, 2))
    setRulesDirty(false)
    setCfgErr('')
  }

  const closeConfig = () => {
    setEditingId(null)
    setDraft(null)
    setCfgErr('')
  }

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault()
    setCreating(true)
    try {
      const next = newNetworkDraft({
        name: newName.trim() || '新网络',
        private: newPrivate,
        cidr: newCidr,
      })
      const nwid = await onCreateNetwork(next)
      if (nwid) {
        setNewOpen(false)
        setNewName('')
      }
    } finally {
      setCreating(false)
    }
  }

  const handleSaveConfig = async () => {
    if (!editingId || !draft) return
    setCfgErr('')

    let parsedRelays: unknown[] = []
    const relayLines = relaysText
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean)
    try {
      parsedRelays = relayLines.map((line) => (line.startsWith('{') ? JSON.parse(line) : line))
    } catch {
      setCfgErr('Relays 格式错误：每行填字符串或合法 JSON 对象')
      setCfgTab('advanced')
      return
    }

    let parsedAuthTokens: Record<string, unknown> | null = draft.authTokens
    if (authTokensText.trim()) {
      try {
        const obj = JSON.parse(authTokensText)
        if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
          throw new Error('must be object')
        }
        parsedAuthTokens = obj as Record<string, unknown>
      } catch {
        setCfgErr('authTokens 必须是合法的 JSON 对象')
        setCfgTab('advanced')
        return
      }
    } else {
      parsedAuthTokens = null
    }

    let parsedRules = draft.rules
    let parsedTags = draft.tags
    let parsedCaps = draft.capabilities
    if (rulesDirty) {
      try {
        const r = JSON.parse(rulesText)
        const t = JSON.parse(tagsText)
        const c = JSON.parse(capsText)
        if (!Array.isArray(r) || !Array.isArray(t) || !Array.isArray(c)) {
          throw new Error('must be arrays')
        }
        parsedRules = r as Record<string, unknown>[]
        parsedTags = t as Record<string, unknown>[]
        parsedCaps = c as Record<string, unknown>[]
      } catch {
        setCfgErr('Rules / Tags / Capabilities 必须是合法的 JSON 数组')
        setCfgTab('rules')
        return
      }
    }

    if (!Number.isFinite(draft.mtu) || draft.mtu < 1280 || draft.mtu > 10000) {
      setCfgErr('MTU 须在 1280–10000 之间')
      setCfgTab('advanced')
      return
    }

    const finalNet: Network = {
      ...draft,
      name: draft.name.trim(),
      relays: parsedRelays,
      authTokens: parsedAuthTokens,
      rules: parsedRules,
      tags: parsedTags,
      capabilities: parsedCaps,
    }

    setSavingCfg(true)
    try {
      const ok = await onSaveNetwork(editingId, finalNet, { includeRules: rulesDirty })
      if (ok) closeConfig()
    } finally {
      setSavingCfg(false)
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold">托管网络</h2>
          <p className="text-xs text-[var(--muted-foreground)] mt-0.5">
            支持 IPv6 多选组合（6PLANE / RFC4193 / ZT）、MTU / 广播 / 组播 / 中继高级参数与 Flow Rules 模板。
          </p>
        </div>
        <button
          type="button"
          onClick={() => setNewOpen(true)}
          className="zt-btn-primary inline-flex items-center gap-1.5 h-8 px-3"
        >
          <PlusIcon />
          <span>新建网络</span>
        </button>
      </div>

      {loading && networks.length === 0 ? (
        <div className="bg-[var(--card)] border border-[var(--border)] rounded-xl py-12 text-center text-xs text-[var(--muted-foreground)]">
          加载中…
        </div>
      ) : networks.length === 0 ? (
        <div className="bg-[var(--card)] border border-[var(--border)] rounded-xl py-12 text-center text-xs text-[var(--muted-foreground)]">
          还没有托管网络，点击右上角「新建网络」开始创建。
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {networks.map((n) => {
            const ms = membersByNetwork[n.id] || []
            const counts = countByNetwork(n, ms)
            const usedIps = ms.reduce((acc, m) => acc + m.ipAssignments.filter((x) => !x.includes(':')).length, 0)
            const cap = ipPoolCapacity(n)
            const pct = cap > 0 ? Math.min(100, Math.round((usedIps / cap) * 100)) : 0
            const v6Modes = [
              n.v6AssignMode.zt ? 'ZT' : null,
              n.v6AssignMode.rfc4193 ? 'RFC4193' : null,
              n.v6AssignMode['6plane'] ? '6PLANE' : null,
            ].filter(Boolean)
            const cidrSummary = n.routes[0]?.target || n.ipPool[0]?.start || '未设网段'

            return (
              <article
                key={n.id}
                className="bg-[var(--card)] border border-[var(--border)] rounded-xl p-4 flex flex-col gap-3.5"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 flex-wrap">
                      <h3 className="text-sm font-semibold truncate">{n.name || '未命名网络'}</h3>
                      <span
                        className={`${n.private ? 'badge-primary' : 'badge-warning'} px-2 py-0.5 rounded-full text-xs`}
                      >
                        {n.private ? 'Private' : 'Public'}
                      </span>
                      {counts.pending > 0 && (
                        <span className="badge-warning px-2 py-0.5 rounded-full text-xs font-mono">
                          {counts.pending} 待审
                        </span>
                      )}
                    </div>
                    <button
                      type="button"
                      onClick={async () => {
                        const ok = await copyText(n.id)
                        onToast(ok ? `已复制 NWID：${n.id}` : '复制失败', ok ? 'success' : 'error')
                      }}
                      className="mt-1 text-xs font-mono text-[var(--muted-foreground)] hover:text-[var(--link)] inline-flex items-center gap-1"
                    >
                      <span>{n.id}</span>
                      <span>复制</span>
                    </button>
                  </div>
                  <span className="badge-muted px-2 py-0.5 rounded text-xs font-mono shrink-0">
                    MTU {n.mtu}
                  </span>
                </div>

                <div className="grid grid-cols-3 gap-2 text-xs">
                  <div className="p-2.5 rounded-lg surface-subtle border border-[var(--card-border)]">
                    <div className="text-[var(--muted-foreground)]">在线成员</div>
                    <div
                      className="font-mono font-semibold text-sm mt-0.5 tabular-nums"
                      style={{ color: 'var(--success)' }}
                    >
                      {counts.online}
                    </div>
                  </div>
                  <div className="p-2.5 rounded-lg surface-subtle border border-[var(--card-border)]">
                    <div className="text-[var(--muted-foreground)]">已授权</div>
                    <div className="font-mono font-semibold text-sm mt-0.5 tabular-nums">
                      {counts.authorized} / {counts.total}
                    </div>
                  </div>
                  <div className="p-2.5 rounded-lg surface-subtle border border-[var(--card-border)]">
                    <div className="text-[var(--muted-foreground)]">托管路由</div>
                    <div className="font-mono font-semibold text-sm mt-0.5 tabular-nums">
                      {n.routes.length} 条
                    </div>
                  </div>
                </div>

                {/* IP Pool utilization bar */}
                <div className="space-y-1.5 text-xs">
                  <div className="flex items-center justify-between gap-2 text-[var(--muted-foreground)]">
                    <span className="truncate">
                      IP 池使用率（<span className="font-mono">{cidrSummary}</span>）
                    </span>
                    <span className="font-mono tabular-nums shrink-0">
                      {cap > 0 ? `${usedIps} / ${cap} (${pct}%)` : `${usedIps} 个已分配`}
                    </span>
                  </div>
                  <div className="w-full h-2 rounded-full overflow-hidden surface-subtle border border-[var(--card-border)]">
                    <div
                      className="h-full rounded-full transition-all"
                      style={{
                        width: `${cap > 0 ? Math.max(pct > 0 ? 4 : 0, pct) : 0}%`,
                        background: pct >= 85 ? 'var(--warning)' : 'var(--primary)',
                      }}
                    />
                  </div>
                </div>

                <div className="flex flex-wrap gap-1.5 text-xs">
                  <span className="badge-muted px-2 py-0.5 rounded font-mono">
                    DNS: {n.dns?.domain || (n.dns?.servers.length ? `${n.dns.servers.length} 台` : '关')}
                  </span>
                  <span className="badge-muted px-2 py-0.5 rounded font-mono">
                    IPv6: {v6Modes.length ? v6Modes.join(' + ') : '关'}
                  </span>
                  <span className="badge-muted px-2 py-0.5 rounded">
                    广播: {n.enableBroadcast ? '开' : '关'}
                  </span>
                  <span className="badge-muted px-2 py-0.5 rounded">
                    流规则: {n.rules.length} 条
                  </span>
                </div>

                <div className="flex items-center justify-between gap-2 pt-2 border-t border-[var(--card-border)]">
                  <button
                    type="button"
                    onClick={() => onSelectMembers(n.id)}
                    className="zt-btn-outline h-8 px-3"
                  >
                    管理成员
                  </button>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => openConfig(n)}
                      className="zt-btn-primary h-8 px-3"
                    >
                      配置网络
                    </button>
                    <button
                      type="button"
                      onClick={async () => {
                        if (
                          !window.confirm(
                            `确定删除网络「${n.name || n.id}」？此操作不可撤销。`,
                          )
                        ) {
                          return
                        }
                        await onDeleteNetwork(n.id)
                      }}
                      className="h-8 px-3 rounded-lg text-xs badge-error font-medium"
                    >
                      删除
                    </button>
                  </div>
                </div>
              </article>
            )
          })}
        </div>
      )}

      {/* New Network Dialog */}
      <NativeDialog
        open={newOpen}
        title="新建 ZeroTier 网络"
        onClose={() => setNewOpen(false)}
        maxWidthClass="w-[min(94vw,460px)]"
      >
        <form onSubmit={handleCreate} className="p-4 space-y-3 text-xs">
          <div>
            <label htmlFor="new-net-name" className="block font-medium mb-1">
              网络名称
            </label>
            <input
              id="new-net-name"
              required
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              placeholder="例如：Branch IoT Mesh"
              className="zt-input w-full h-9 px-3"
              autoFocus
            />
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label htmlFor="new-net-privacy" className="block font-medium mb-1">
                访问控制
              </label>
              <select
                id="new-net-privacy"
                value={newPrivate ? 'private' : 'public'}
                onChange={(e) => setNewPrivate(e.target.value === 'private')}
                className="zt-input w-full h-9 px-2.5"
              >
                <option value="private">Private（需授权）</option>
                <option value="public">Public（开放加入）</option>
              </select>
            </div>
            <div>
              <label htmlFor="new-net-cidr" className="block font-medium mb-1">
                IPv4 网段预设
              </label>
              <select
                id="new-net-cidr"
                value={newCidr}
                onChange={(e) => setNewCidr(e.target.value)}
                className="zt-input w-full h-9 px-2.5 font-mono"
              >
                <option value="10.99.0.0/24">10.99.0.0/24</option>
                <option value="10.147.20.0/24">10.147.20.0/24</option>
                <option value="172.24.0.0/24">172.24.0.0/24</option>
                <option value="192.168.192.0/24">192.168.192.0/24</option>
              </select>
            </div>
          </div>
          <div className="flex items-center justify-end gap-2 pt-3 border-t border-[var(--border)]">
            <button
              type="button"
              onClick={() => setNewOpen(false)}
              className="zt-btn-outline h-8 px-3"
            >
              取消
            </button>
            <button type="submit" disabled={creating} className="zt-btn-primary h-8 px-4">
              {creating ? '创建中…' : '创建网络'}
            </button>
          </div>
        </form>
      </NativeDialog>

      {/* 4-Tab Network Config Dialog */}
      <NativeDialog
        open={!!editingId && !!draft}
        title={draft ? `配置网络 · ${draft.name || '未命名网络'}` : '配置网络'}
        subtitle={editingId || undefined}
        onClose={closeConfig}
        maxWidthClass="w-[min(96vw,740px)]"
        footer={
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="text-[var(--muted-foreground)]">
              {rulesDirty ? '已修改流规则/标签，保存时一并提交控制器' : '修改在点击保存后同步至控制器'}
            </span>
            <div className="flex items-center gap-2">
              <button type="button" onClick={closeConfig} className="zt-btn-outline h-8 px-3">
                取消
              </button>
              <button
                type="button"
                disabled={savingCfg}
                onClick={handleSaveConfig}
                className="zt-btn-primary h-8 px-4"
              >
                {savingCfg ? '保存中…' : '保存网络配置'}
              </button>
            </div>
          </div>
        }
      >
        {draft && (
          <div>
            <div className="px-4 border-b border-[var(--border)] sticky top-0 bg-[var(--card)] z-10">
              <TabList<CfgTab>
                ariaLabel="网络配置分页"
                value={cfgTab}
                onChange={setCfgTab}
                tabs={[
                  { id: 'basic', label: '基础与 IPv6 多选' },
                  { id: 'ip', label: 'IP 池 / 路由 / DNS' },
                  { id: 'advanced', label: '高级参数' },
                  { id: 'rules', label: '流规则与标签' },
                ]}
              />
            </div>

            <div className="p-4 text-xs space-y-4">
              {cfgErr && (
                <div role="alert" className="badge-error px-3 py-2 rounded-lg">
                  {cfgErr}
                </div>
              )}

              {cfgTab === 'basic' && (
                <div className="space-y-4">
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div>
                      <label htmlFor="cfg-net-name" className="block font-medium mb-1">
                        网络名称
                      </label>
                      <input
                        id="cfg-net-name"
                        value={draft.name}
                        onChange={(e) => setDraft({ ...draft, name: e.target.value })}
                        className="zt-input w-full h-9 px-3"
                      />
                    </div>
                    <div>
                      <label htmlFor="cfg-net-privacy" className="block font-medium mb-1">
                        访问策略
                      </label>
                      <select
                        id="cfg-net-privacy"
                        value={draft.private ? 'private' : 'public'}
                        onChange={(e) =>
                          setDraft({ ...draft, private: e.target.value === 'private' })
                        }
                        className="zt-input w-full h-9 px-2.5"
                      >
                        <option value="private">Private（管理员审批授权）</option>
                        <option value="public">Public（任意节点加入）</option>
                      </select>
                    </div>
                  </div>

                  <div className="p-3.5 rounded-xl surface-subtle border border-[var(--card-border)] flex items-center justify-between gap-3">
                    <div>
                      <div className="font-medium">IPv4 自动分配 (v4AssignMode.zt)</div>
                      <div className="text-[var(--muted-foreground)] mt-0.5">
                        开启后从分配池自动为新授权成员下发 IPv4。
                      </div>
                    </div>
                    <Switch
                      checked={draft.v4AssignMode === 'zt'}
                      ariaLabel="IPv4 自动分配"
                      onChange={() =>
                        setDraft({
                          ...draft,
                          v4AssignMode: (draft.v4AssignMode === 'zt' ? 'none' : 'zt') as V4Mode,
                        })
                      }
                    />
                  </div>

                  <div className="p-3.5 rounded-xl surface-subtle border border-[var(--card-border)] space-y-2.5">
                    <div>
                      <div className="font-medium">IPv6 多选组合</div>
                      <div className="text-[var(--muted-foreground)] mt-0.5">
                        ZeroTier 原生支持同时开启以下三种 IPv6 寻址模式：
                      </div>
                    </div>
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                      {([
                        ['zt', 'ZT 自动分配', '基于 IPv6 地址池'],
                        ['rfc4193', 'RFC4193', '私有 fdxx::/88 地址'],
                        ['6plane', '6PLANE', '每节点 /80 路由块'],
                      ] as const).map(([key, title, sub]) => (
                        <label
                          key={key}
                          className="p-2.5 rounded-lg bg-[var(--card)] border border-[var(--border)] flex items-start gap-2 cursor-pointer"
                        >
                          <input
                            type="checkbox"
                            checked={draft.v6AssignMode[key]}
                            onChange={(e) =>
                              setDraft({
                                ...draft,
                                v6AssignMode: { ...draft.v6AssignMode, [key]: e.target.checked },
                              })
                            }
                            className="mt-0.5 rounded accent-[var(--primary)]"
                          />
                          <span>
                            <span className="block font-medium">{title}</span>
                            <span className="block text-[var(--muted-foreground)]">{sub}</span>
                          </span>
                        </label>
                      ))}
                    </div>
                  </div>
                </div>
              )}

              {cfgTab === 'ip' && (
                <div className="space-y-4">
                  {/* Pools */}
                  <div className="space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="font-medium">IPv4 地址分配池</span>
                      <button
                        type="button"
                        onClick={() =>
                          setDraft({
                            ...draft,
                            ipPool: [
                              ...draft.ipPool,
                              { id: `p${Date.now()}`, start: '', end: '' },
                            ],
                          })
                        }
                        className="text-[var(--link)] hover:underline"
                      >
                        + 添加地址池
                      </button>
                    </div>
                    {draft.ipPool.length === 0 && (
                      <div className="text-[var(--muted-foreground)]">未配置地址池</div>
                    )}
                    {draft.ipPool.map((p, i) => (
                      <div key={p.id} className="flex flex-wrap sm:flex-nowrap items-center gap-2">
                        <input
                          value={p.start}
                          onChange={(e) => {
                            const next = [...draft.ipPool]
                            next[i] = { ...p, start: e.target.value }
                            setDraft({ ...draft, ipPool: next })
                          }}
                          placeholder="起始 IP，如 10.88.8.10"
                          className="zt-input flex-1 min-w-[120px] h-8 px-2.5 font-mono"
                        />
                        <span className="text-[var(--muted-foreground)]">→</span>
                        <input
                          value={p.end}
                          onChange={(e) => {
                            const next = [...draft.ipPool]
                            next[i] = { ...p, end: e.target.value }
                            setDraft({ ...draft, ipPool: next })
                          }}
                          placeholder="结束 IP，如 10.88.8.240"
                          className="zt-input flex-1 min-w-[120px] h-8 px-2.5 font-mono"
                        />
                        <button
                          type="button"
                          onClick={() =>
                            setDraft({
                              ...draft,
                              ipPool: draft.ipPool.filter((_, idx) => idx !== i),
                            })
                          }
                          className="px-2.5 h-8 rounded-lg badge-error shrink-0"
                        >
                          删
                        </button>
                      </div>
                    ))}
                  </div>

                  {/* Routes */}
                  <div className="space-y-2 pt-3 border-t border-[var(--card-border)]">
                    <div className="flex items-center justify-between">
                      <span className="font-medium">托管路由表</span>
                      <button
                        type="button"
                        onClick={() =>
                          setDraft({
                            ...draft,
                            routes: [
                              ...draft.routes,
                              { id: `r${Date.now()}`, target: '', via: '' },
                            ],
                          })
                        }
                        className="text-[var(--link)] hover:underline"
                      >
                        + 添加路由
                      </button>
                    </div>
                    {draft.routes.length === 0 && (
                      <div className="text-[var(--muted-foreground)]">未配置托管路由</div>
                    )}
                    {draft.routes.map((r, i) => (
                      <div key={r.id} className="flex flex-wrap sm:flex-nowrap items-center gap-2">
                        <input
                          value={r.target}
                          onChange={(e) => {
                            const next = [...draft.routes]
                            next[i] = { ...r, target: e.target.value }
                            setDraft({ ...draft, routes: next })
                          }}
                          placeholder="目标 CIDR，如 192.168.10.0/24"
                          className="zt-input flex-1 min-w-[130px] h-8 px-2.5 font-mono"
                        />
                        <input
                          value={r.via}
                          onChange={(e) => {
                            const next = [...draft.routes]
                            next[i] = { ...r, via: e.target.value }
                            setDraft({ ...draft, routes: next })
                          }}
                          placeholder="网关 IP（留空为直连）"
                          className="zt-input flex-1 min-w-[130px] h-8 px-2.5 font-mono"
                        />
                        <button
                          type="button"
                          onClick={() =>
                            setDraft({
                              ...draft,
                              routes: draft.routes.filter((_, idx) => idx !== i),
                            })
                          }
                          className="px-2.5 h-8 rounded-lg badge-error shrink-0"
                        >
                          删
                        </button>
                      </div>
                    ))}
                  </div>

                  {/* DNS */}
                  <div className="space-y-2 pt-3 border-t border-[var(--card-border)]">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-medium">推送 DNS（ZeroTier 1.6+）</span>
                      <button
                        type="button"
                        onClick={() => {
                          setDraft({ ...draft, dns: null })
                          onToast('已标记清空 DNS（保存后下发空对象）', 'info')
                        }}
                        className="zt-btn-outline px-2.5 py-1 text-[var(--muted-foreground)]"
                      >
                        一键清空 DNS
                      </button>
                    </div>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                      <input
                        value={draft.dns?.domain || ''}
                        onChange={(e) =>
                          setDraft({
                            ...draft,
                            dns: {
                              domain: e.target.value,
                              servers: draft.dns?.servers || [],
                            },
                          })
                        }
                        placeholder="搜索域名，例如 home.lan"
                        className="zt-input h-8 px-2.5 font-mono"
                      />
                      <input
                        value={(draft.dns?.servers || []).join(', ')}
                        onChange={(e) => {
                          const servers = e.target.value
                            .split(',')
                            .map((s) => s.trim())
                            .filter(Boolean)
                          const domain = draft.dns?.domain || ''
                          setDraft({
                            ...draft,
                            dns: domain || servers.length ? { domain, servers } : null,
                          })
                        }}
                        placeholder="DNS 服务器，逗号分隔"
                        className="zt-input h-8 px-2.5 font-mono"
                      />
                    </div>
                    <p className="text-[var(--muted-foreground)]">
                      注：清空 DNS 时前端会提交{' '}
                      <span className="font-mono">{'{"domain":"","servers":[]}'}</span>
                      ，规避嵌入式控制器忽略 null。
                    </p>
                  </div>
                </div>
              )}

              {cfgTab === 'advanced' && (
                <div className="space-y-4">
                  <div className="p-3.5 rounded-xl surface-subtle border border-[var(--card-border)] space-y-2.5">
                    <div className="flex items-center justify-between gap-2">
                      <label htmlFor="cfg-mtu-input" className="font-medium">
                        MTU（最大传输单元，1280–10000）
                      </label>
                      <input
                        id="cfg-mtu-input"
                        type="number"
                        min={1280}
                        max={10000}
                        value={draft.mtu}
                        onChange={(e) =>
                          setDraft({ ...draft, mtu: Number(e.target.value) || 1280 })
                        }
                        className="zt-input w-24 h-7 px-2 font-mono text-right"
                      />
                    </div>
                    <input
                      type="range"
                      min={1280}
                      max={2800}
                      step={10}
                      value={Math.min(2800, Math.max(1280, draft.mtu))}
                      onChange={(e) => setDraft({ ...draft, mtu: Number(e.target.value) })}
                      className="w-full accent-[var(--primary)]"
                    />
                    <div className="flex flex-wrap gap-1.5">
                      {[1280, 1400, 1500, 2800].map((v) => (
                        <button
                          key={v}
                          type="button"
                          onClick={() => setDraft({ ...draft, mtu: v })}
                          className={`px-2 py-1 rounded border font-mono ${
                            draft.mtu === v
                              ? 'badge-primary'
                              : 'border-[var(--border)] bg-[var(--card)] hover:border-[var(--primary)]'
                          }`}
                        >
                          {v}
                        </button>
                      ))}
                    </div>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div className="p-3.5 rounded-xl surface-subtle border border-[var(--card-border)] flex items-center justify-between gap-2">
                      <div>
                        <div className="font-medium">启用广播 (enableBroadcast)</div>
                        <div className="text-[var(--muted-foreground)] mt-0.5">
                          支持 mDNS / SMB 局域网发现
                        </div>
                      </div>
                      <Switch
                        checked={draft.enableBroadcast}
                        ariaLabel="启用广播"
                        onChange={() =>
                          setDraft({ ...draft, enableBroadcast: !draft.enableBroadcast })
                        }
                      />
                    </div>
                    <div className="p-3.5 rounded-xl surface-subtle border border-[var(--card-border)]">
                      <label htmlFor="cfg-multicast" className="block font-medium mb-1">
                        组播接收上限 (multicastLimit)
                      </label>
                      <input
                        id="cfg-multicast"
                        type="number"
                        min={0}
                        max={256}
                        value={draft.multicastLimit}
                        onChange={(e) =>
                          setDraft({
                            ...draft,
                            multicastLimit: Math.max(0, Number(e.target.value) || 0),
                          })
                        }
                        className="zt-input w-full h-8 px-2.5 font-mono"
                      />
                    </div>
                  </div>

                  <div>
                    <label htmlFor="cfg-relays" className="block font-medium mb-1">
                      自定义中继 relays（每行一项，支持字符串或 JSON）
                    </label>
                    <textarea
                      id="cfg-relays"
                      rows={3}
                      value={relaysText}
                      onChange={(e) => setRelaysText(e.target.value)}
                      placeholder="留空使用默认 Planet/Moon 路由"
                      className="zt-input w-full p-2.5 font-mono"
                    />
                  </div>

                  <div>
                    <label htmlFor="cfg-authtokens" className="block font-medium mb-1">
                      自动授权令牌 authTokens（JSON 对象，留空关闭）
                    </label>
                    <textarea
                      id="cfg-authtokens"
                      rows={3}
                      value={authTokensText}
                      onChange={(e) => setAuthTokensText(e.target.value)}
                      placeholder='{"token": {"maxUses": 5}}'
                      className="zt-input w-full p-2.5 font-mono"
                    />
                  </div>
                </div>
              )}

              {cfgTab === 'rules' && (
                <div className="space-y-4">
                  <div>
                    <div className="font-medium mb-2">安全模板一键套用</div>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                      {FLOW_TEMPLATES.map((tpl) => (
                        <button
                          key={tpl.id}
                          type="button"
                          onClick={() => {
                            setRulesText(JSON.stringify(tpl.rules, null, 2))
                            setRulesDirty(true)
                            onToast(`已载入模板：${tpl.label}（点击保存生效）`, 'info')
                          }}
                          className="p-2.5 rounded-lg border border-[var(--border)] bg-[var(--card)] hover:border-[var(--primary)] text-left transition-colors"
                        >
                          <div className="font-medium">{tpl.label}</div>
                          <div className="text-[var(--muted-foreground)] mt-0.5">
                            {tpl.desc} · {tpl.rules.length} 条
                          </div>
                        </button>
                      ))}
                    </div>
                  </div>

                  <div>
                    <label htmlFor="cfg-rules-json" className="block font-medium mb-1">
                      Compiled Flow Rules（JSON 数组）
                    </label>
                    <textarea
                      id="cfg-rules-json"
                      rows={7}
                      value={rulesText}
                      onChange={(e) => {
                        setRulesText(e.target.value)
                        setRulesDirty(true)
                      }}
                      className="zt-input w-full p-2.5 font-mono text-[var(--code-foreground)]"
                    />
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div>
                      <label htmlFor="cfg-tags-json" className="block font-medium mb-1">
                        Tags 定义（JSON 数组）
                      </label>
                      <textarea
                        id="cfg-tags-json"
                        rows={4}
                        value={tagsText}
                        onChange={(e) => {
                          setTagsText(e.target.value)
                          setRulesDirty(true)
                        }}
                        className="zt-input w-full p-2.5 font-mono text-[var(--code-foreground)]"
                      />
                    </div>
                    <div>
                      <label htmlFor="cfg-caps-json" className="block font-medium mb-1">
                        Capabilities 定义（JSON 数组）
                      </label>
                      <textarea
                        id="cfg-caps-json"
                        rows={4}
                        value={capsText}
                        onChange={(e) => {
                          setCapsText(e.target.value)
                          setRulesDirty(true)
                        }}
                        className="zt-input w-full p-2.5 font-mono text-[var(--code-foreground)]"
                      />
                    </div>
                  </div>
                </div>
              )}
            </div>
          </div>
        )}
      </NativeDialog>
    </div>
  )
}
