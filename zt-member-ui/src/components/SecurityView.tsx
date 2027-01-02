import React, { useEffect, useId, useState } from 'react'
import {
  ApiKey,
  ApiKeyIssued,
  CapabilityInfo,
  CapabilityPreset,
  ControllerStatus,
  McpClient,
  McpClientCreated,
  Network,
  copyText,
  createApiKey,
  createMcpClient,
  fetchApiKeys,
  fetchCapabilities,
  fetchMcpClients,
  revokeApiKey,
  revokeMcpClient,
  revokeMcpClientTokens,
  updateApiKey,
  updateMcpClient,
} from '../lib'
import {
  AuthUser,
  PasskeyCapabilities,
  PasskeyItem,
  ProviderIconType,
  deletePasskey,
  detectPasskeyCapabilities,
  fetchPasskeys,
  lookupAaguid,
  registerPasskey,
  renamePasskey,
  signalAllAcceptedCredentials,
  signalCurrentUserDetails,
  updateAdminUser,
} from '../passkey'
import { NativeDialog, TabList, ThemeSelector, ToastKind, formatDuration, parseApiError } from './ui'

type SecurityTab = 'mcp' | 'apikeys' | 'passkey' | 'system'

const AT_PRESETS = [
  { label: '15 分钟', secs: 900 },
  { label: '1 小时', secs: 3600 },
  { label: '4 小时', secs: 14400 },
  { label: '24 小时', secs: 86400 },
]

const RT_PRESETS = [
  { label: '1 天', secs: 86400 },
  { label: '7 天', secs: 604800 },
  { label: '30 天', secs: 2592000 },
  { label: '90 天', secs: 7776000 },
]

function levelBadgeClass(level: string): string {
  switch (level) {
    case 'L1':
      return 'badge-success'
    case 'L2':
      return 'badge-primary'
    case 'L3':
      return 'badge-warning'
    case 'L4':
      return 'badge-error'
    default:
      return 'badge-muted'
  }
}

function riskBadge(risk: string): { text: string; cls: string } {
  switch (risk) {
    case 'low':
      return { text: '低风险', cls: 'badge-success' }
    case 'medium':
      return { text: '中风险', cls: 'badge-primary' }
    case 'high':
      return { text: '高风险', cls: 'badge-warning' }
    case 'critical':
      return { text: '极高风险', cls: 'badge-error' }
    default:
      return { text: risk, cls: 'badge-muted' }
  }
}

function sameScopeSet(a: string[], b: string[]): boolean {
  if (a.length !== b.length) return false
  const setA = new Set(a)
  return b.every((x) => setA.has(x))
}

function computeClientLevel(scopes: string[], caps: CapabilityInfo[]): string {
  const rank: Record<string, number> = { L1: 1, L2: 2, L3: 3, L4: 4 }
  let best = 0
  let bestLabel = 'L0'
  for (const s of scopes) {
    const info = caps.find((c) => c.id === s)
    const lv =
      info?.level ??
      (s === 'danger:delete' || s === 'node:admin'
        ? 'L4'
        : s === 'network:write' || s === 'rules:write'
          ? 'L3'
          : s === 'member:write'
            ? 'L2'
            : s === 'obs:read'
              ? 'L1'
              : 'L0')
    const r = rank[lv] ?? 0
    if (r > best) {
      best = r
      bestLabel = lv
    }
  }
  return bestLabel
}

function CapabilityBadges({
  level,
  preset,
  scopes,
  allowedNetworks,
  capabilities,
}: {
  level: string
  preset: string | null
  scopes: string[]
  allowedNetworks: string[]
  capabilities: CapabilityInfo[]
}) {
  const capMap = new Map(capabilities.map((c) => [c.id, c]))
  return (
    <div className="flex items-center gap-1.5 flex-wrap mt-1">
      <span className={`text-xs font-medium px-2 py-0.5 rounded-full ${levelBadgeClass(level)}`}>
        {preset ? preset : `${level} 自定义`}
      </span>
      {scopes.map((s) => {
        const info = capMap.get(s)
        return (
          <span
            key={s}
            title={info?.description || s}
            className="text-xs px-1.5 py-0.5 rounded font-mono badge-muted"
          >
            {info ? info.name : s}
          </span>
        )
      })}
      {allowedNetworks.length > 0 && (
        <span className="text-xs px-2 py-0.5 rounded-full badge-primary">
          限 {allowedNetworks.length} 网
        </span>
      )}
    </div>
  )
}

function CapabilityPicker({
  capabilities,
  presets,
  scopes,
  onChangeScopes,
  allowedNetworks,
  onChangeNetworks,
  networks,
  compact = false,
  mode = 'both',
}: {
  capabilities: CapabilityInfo[]
  presets: CapabilityPreset[]
  scopes: string[]
  onChangeScopes: (next: string[]) => void
  allowedNetworks: string[]
  onChangeNetworks: (next: string[]) => void
  networks: Network[]
  compact?: boolean
  mode?: 'mcp' | 'rest' | 'both'
}) {
  const uid = useId()
  const activePreset = presets.find((p) => sameScopeSet(scopes, p.scopes))
  const maxLevel = computeClientLevel(scopes, capabilities)
  const unlockedToolsList = capabilities
    .filter((c) => scopes.includes(c.id))
    .flatMap((c) => c.tools)
  const effectiveToolsList =
    scopes.includes('network:write') && allowedNetworks.length > 0
      ? unlockedToolsList.filter((t) => t !== 'zt_create_network')
      : unlockedToolsList

  const toggleScope = (id: string) => {
    const has = scopes.includes(id)
    onChangeScopes(has ? scopes.filter((s) => s !== id) : [...scopes, id])
  }

  const toggleNetwork = (nwid: string) => {
    const norm = nwid.toLowerCase()
    const has = allowedNetworks.includes(norm)
    onChangeNetworks(has ? allowedNetworks.filter((n) => n !== norm) : [...allowedNetworks, norm])
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <span className="font-medium">
          能力等级预设（{activePreset ? `预设 ${activePreset.id}` : `自定义 · 最高 ${maxLevel}`}）
        </span>
        {mode !== 'rest' && (
          <span className="badge-primary px-2.5 py-0.5 rounded-full font-mono tabular-nums">
            已解锁 {effectiveToolsList.length} / 25 个 MCP 工具
          </span>
        )}
      </div>

      {presets.length > 0 && (
        <div className="flex flex-wrap gap-1.5">
          {presets.map((p) => {
            const selected = activePreset?.id === p.id
            return (
              <button
                key={p.id}
                type="button"
                aria-pressed={selected}
                onClick={() => onChangeScopes([...p.scopes])}
                title={p.description}
                className={`px-2.5 py-1 rounded-lg border text-xs font-medium transition-colors ${
                  selected
                    ? 'badge-primary'
                    : 'border-[var(--border)] bg-[var(--card)] hover:border-[var(--primary)]'
                }`}
              >
                {p.name}
              </button>
            )
          })}
        </div>
      )}

      <div className={compact ? 'grid grid-cols-1 sm:grid-cols-2 gap-2' : 'grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2'}>
        {capabilities.map((cap) => {
          const checked = scopes.includes(cap.id)
          const risk = riskBadge(cap.risk)
          const inputId = `${uid}-cap-${cap.id}`
          return (
            <label
              key={cap.id}
              htmlFor={inputId}
              className={`p-3 rounded-xl border cursor-pointer transition-colors flex items-start gap-2.5 text-xs ${
                checked
                  ? 'surface-subtle border-[var(--primary)]'
                  : 'bg-[var(--card)] border-[var(--border)] hover:border-[var(--muted-foreground)]'
              }`}
            >
              <input
                id={inputId}
                type="checkbox"
                checked={checked}
                onChange={() => toggleScope(cap.id)}
                className="mt-0.5 rounded accent-[var(--primary)] shrink-0"
              />
              <span className="min-w-0 flex-1 space-y-1">
                <span className="flex items-center gap-1.5 flex-wrap">
                  <span className={`${levelBadgeClass(cap.level)} px-1.5 py-0.5 rounded font-mono`}>
                    {cap.level}
                  </span>
                  <span className="font-medium">{cap.name}</span>
                  <span className={`${risk.cls} px-1.5 py-0.5 rounded`}>{risk.text}</span>
                </span>
                {!compact && (
                  <span className="block text-[var(--muted-foreground)] leading-relaxed">
                    {cap.description}
                  </span>
                )}
                <span className="block font-mono text-[var(--muted-foreground)]">
                  {cap.id} · {cap.tools.length} 工具
                </span>
              </span>
            </label>
          )
        })}
      </div>

      {capabilities.length === 0 && (
        <div className="text-xs text-[var(--muted-foreground)]">正在加载能力定义…</div>
      )}

      {mode !== 'rest' && !compact && (
        <div className="p-3 rounded-xl surface-subtle border border-[var(--card-border)] space-y-2 text-xs">
          <div className="font-medium">实时解锁工具预览（{effectiveToolsList.length}）</div>
          <div className="flex flex-wrap gap-1.5">
            {effectiveToolsList.length > 0 ? (
              effectiveToolsList.map((t) => (
                <span
                  key={t}
                  className="px-2 py-0.5 rounded bg-[var(--card)] border border-[var(--border)] font-mono"
                >
                  {t}
                </span>
              ))
            ) : (
              <span className="text-[var(--muted-foreground)]">请至少勾选一项能力</span>
            )}
          </div>
        </div>
      )}

      {networks.length > 0 && (
        <div className="p-3 rounded-xl surface-subtle border border-[var(--card-border)] space-y-2 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-medium">
              允许操作的网络范围{' '}
              <span className="font-normal text-[var(--muted-foreground)]">
                （{allowedNetworks.length === 0 ? '全不选 = 全部网络' : `仅限 ${allowedNetworks.length} 个，禁用创建新网络`}）
              </span>
            </span>
            {allowedNetworks.length > 0 && (
              <button
                type="button"
                onClick={() => onChangeNetworks([])}
                className="text-[var(--link)] hover:underline"
              >
                清除限制
              </button>
            )}
          </div>
          <div className="flex flex-wrap gap-2">
            {networks.map((n) => {
              const norm = n.id.toLowerCase()
              const ck = allowedNetworks.includes(norm)
              return (
                <label
                  key={norm}
                  className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border cursor-pointer ${
                    ck
                      ? 'bg-[var(--card)] border-[var(--primary)]'
                      : 'bg-[var(--card)] border-[var(--border)]'
                  }`}
                >
                  <input
                    type="checkbox"
                    checked={ck}
                    onChange={() => toggleNetwork(norm)}
                    className="rounded accent-[var(--primary)]"
                  />
                  <span className="truncate max-w-[160px]">{n.name || '未命名网络'}</span>
                  <span className="font-mono text-[var(--muted-foreground)]">{norm.slice(-6)}</span>
                </label>
              )
            })}
          </div>
        </div>
      )}
    </div>
  )
}

function PasskeyProviderIcon({ type }: { type: ProviderIconType }) {
  return (
    <span
      className="w-9 h-9 rounded-xl flex items-center justify-center shrink-0 border border-[var(--border)] bg-[var(--card)]"
      style={{ color: 'var(--primary)' }}
      aria-hidden="true"
    >
      {type === 'key' ? (
        <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
          <circle cx="8" cy="12" r="4" />
          <path d="M12 12h9M18 12v3M21 12v2" />
        </svg>
      ) : type === 'vault' ? (
        <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
          <path d="M12 3l7 3v6c0 4.5-3 7.8-7 9-4-1.2-7-4.5-7-9V6l7-3z" />
          <circle cx="12" cy="11" r="2" />
        </svg>
      ) : (
        <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
          <path d="M12 3a5 5 0 0 1 5 5v2H7V8a5 5 0 0 1 5-5z" />
          <rect x="5" y="10" width="14" height="10" rx="2.5" />
          <circle cx="12" cy="15" r="1.4" fill="currentColor" stroke="none" />
        </svg>
      )}
    </span>
  )
}

function McpClientManager({
  networks,
  capabilities,
  presets,
  onToast,
}: {
  networks: Network[]
  capabilities: CapabilityInfo[]
  presets: CapabilityPreset[]
  onToast: (text: string, kind?: ToastKind) => void
}) {
  const [clients, setClients] = useState<McpClient[]>([])
  const [localCaps, setLocalCaps] = useState<CapabilityInfo[]>(capabilities)
  const [localPresets, setLocalPresets] = useState<CapabilityPreset[]>(presets)
  const [mcpUrl, setMcpUrl] = useState('')
  const [tokenUrl, setTokenUrl] = useState('')
  const [refreshUrl, setRefreshUrl] = useState('')
  const [created, setCreated] = useState<McpClientCreated | null>(null)

  const [name, setName] = useState('')
  const [selectedScopes, setSelectedScopes] = useState<string[]>(['obs:read'])
  const [selectedNets, setSelectedNets] = useState<string[]>([])
  const [atPreset, setAtPreset] = useState<string>('3600')
  const [atCustomMin, setAtCustomMin] = useState('60')
  const [rtPreset, setRtPreset] = useState<string>('604800')
  const [rtCustomHours, setRtCustomHours] = useState('168')

  const [editingId, setEditingId] = useState<string | null>(null)
  const [editName, setEditName] = useState('')
  const [editScopes, setEditScopes] = useState<string[]>(['obs:read'])
  const [editNets, setEditNets] = useState<string[]>([])
  const [editAtMin, setEditAtMin] = useState('60')
  const [editRtHours, setEditRtHours] = useState('168')

  const [loading, setLoading] = useState(false)
  const [err, setErr] = useState('')

  const effCaps = localCaps.length > 0 ? localCaps : capabilities
  const effPresets = localPresets.length > 0 ? localPresets : presets

  const load = async () => {
    try {
      const data = await fetchMcpClients()
      setClients(data.clients)
      setMcpUrl(data.mcpUrl)
      setTokenUrl(data.tokenUrl)
      setRefreshUrl(data.refreshUrl)
      if (data.capabilities?.length) setLocalCaps(data.capabilities)
      if (data.presets?.length) setLocalPresets(data.presets)
    } catch (e) {
      setErr(parseApiError(e))
    }
  }

  useEffect(() => {
    load()
  }, [])

  const fmt = (t: number | null) => (t ? new Date(t * 1000).toLocaleString() : '从未')

  const onCreate = async (e: React.FormEvent) => {
    e.preventDefault()
    setErr('')
    if (selectedScopes.length === 0) {
      setErr('请至少勾选一项能力权限')
      return
    }
    const accessTtlSecs =
      atPreset === 'custom' ? Math.round(Number(atCustomMin) * 60) : Number(atPreset)
    const refreshTtlSecs =
      rtPreset === 'custom' ? Math.round(Number(rtCustomHours) * 3600) : Number(rtPreset)
    if (!Number.isFinite(accessTtlSecs) || accessTtlSecs < 60 || accessTtlSecs > 86400) {
      setErr('Access Token 有效期须在 1 分钟到 24 小时之间')
      return
    }
    if (!Number.isFinite(refreshTtlSecs) || refreshTtlSecs < 300 || refreshTtlSecs > 31536000) {
      setErr('Refresh Token 有效期须在 5 分钟到 365 天之间')
      return
    }
    if (accessTtlSecs > refreshTtlSecs) {
      setErr('Access Token 有效期不能大于 Refresh Token 有效期')
      return
    }
    setLoading(true)
    try {
      const c = await createMcpClient({
        name,
        scopes: selectedScopes,
        allowedNetworks: selectedNets,
        accessTtlSecs,
        refreshTtlSecs,
      })
      setCreated(c)
      setName('')
      onToast('已签发新的 MCP AK/SK 客户端', 'success')
      await load()
    } catch (ex) {
      setErr(parseApiError(ex))
    } finally {
      setLoading(false)
    }
  }

  const startEdit = (c: McpClient) => {
    setEditingId(c.id)
    setEditName(c.name)
    setEditScopes([...c.scopes])
    setEditNets([...(c.allowedNetworks || [])])
    setEditAtMin(String(Math.max(1, Math.round(c.accessTtlSecs / 60))))
    setEditRtHours(String(Math.max(1, Math.round(c.refreshTtlSecs / 3600))))
    setErr('')
  }

  const onSaveEdit = async (id: string) => {
    if (editScopes.length === 0) {
      setErr('请至少勾选一项能力权限')
      return
    }
    const accessTtlSecs = Math.round(Number(editAtMin) * 60)
    const refreshTtlSecs = Math.round(Number(editRtHours) * 3600)
    if (!Number.isFinite(accessTtlSecs) || accessTtlSecs < 60 || accessTtlSecs > 86400) {
      setErr('Access Token 有效期须在 1–1440 分钟之间')
      return
    }
    if (!Number.isFinite(refreshTtlSecs) || refreshTtlSecs < 300 || refreshTtlSecs > 31536000) {
      setErr('Refresh Token 有效期须在 5 分钟到 365 天之间')
      return
    }
    if (accessTtlSecs > refreshTtlSecs) {
      setErr('Access Token 有效期不能大于 Refresh Token 有效期')
      return
    }
    setLoading(true)
    setErr('')
    try {
      await updateMcpClient(id, {
        name: editName.trim(),
        scopes: editScopes,
        allowedNetworks: editNets,
        accessTtlSecs,
        refreshTtlSecs,
      })
      setEditingId(null)
      onToast('已更新授权配置（对当前令牌立即生效）', 'success')
      await load()
    } catch (e) {
      setErr(parseApiError(e))
    } finally {
      setLoading(false)
    }
  }

  const curlSnippet = created
    ? `# 1) 用 AK / SK 换取 Access Token + Refresh Token
curl -sS -X POST '${tokenUrl}' \\
  -H 'Content-Type: application/json' \\
  -d '{"grant_type":"client_credentials","ak":"${created.ak}","sk":"${created.sk}"}'

# 2) 用 Refresh Token 轮换刷新
curl -sS -X POST '${refreshUrl || tokenUrl}' \\
  -H 'Content-Type: application/json' \\
  -d '{"refresh_token":"<REFRESH_TOKEN>"}'

# 3) 调用 MCP Streamable HTTP 端点
curl -sS -X POST '${mcpUrl}' \\
  -H 'Authorization: Bearer <ACCESS_TOKEN>' \\
  -H 'Content-Type: application/json' \\
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'`
    : ''

  return (
    <div className="space-y-5 text-xs">
      <p className="text-[var(--muted-foreground)] leading-relaxed">
        为每个智能体单独签发一对 AK/SK，支持按 <strong>L1–L4 能力等级</strong>预设或自由组合 6 项原子能力与网络白名单；Access/Refresh Token 自动轮换并检测重用。<strong>AK 超过 30 天无访问将自动禁用，需重新签发授权。</strong>
      </p>

      {mcpUrl && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
          {[
            { label: 'MCP 端点', val: mcpUrl },
            { label: 'Token 端点', val: tokenUrl },
          ].map((item) => (
            <div
              key={item.label}
              className="p-2.5 rounded-xl surface-subtle border border-[var(--card-border)] flex items-center justify-between gap-2"
            >
              <span className="text-[var(--muted-foreground)] shrink-0">{item.label}</span>
              <code className="font-mono truncate flex-1 text-right">{item.val}</code>
              <button
                type="button"
                onClick={async () => {
                  const ok = await copyText(item.val)
                  onToast(ok ? `已复制${item.label}` : '复制失败', ok ? 'success' : 'error')
                }}
                className="text-[var(--link)] hover:underline shrink-0"
              >
                复制
              </button>
            </div>
          ))}
        </div>
      )}

      {err && (
        <div role="alert" className="badge-error px-3 py-2 rounded-lg">
          {err}
        </div>
      )}

      <form onSubmit={onCreate} className="space-y-4 p-4 rounded-xl surface-subtle border border-[var(--card-border)]">
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div>
            <label htmlFor="mcp-name" className="block font-medium mb-1">
              智能体名称
            </label>
            <input
              id="mcp-name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="例如：Claude-NetOps"
              className="zt-input w-full h-9 px-3"
            />
          </div>
          <div>
            <label htmlFor="mcp-at" className="block font-medium mb-1">
              Access Token 有效期
            </label>
            <div className="flex gap-1.5">
              <select
                id="mcp-at"
                value={atPreset}
                onChange={(e) => setAtPreset(e.target.value)}
                className="zt-input flex-1 min-w-0 h-9 px-2.5"
              >
                {AT_PRESETS.map((p) => (
                  <option key={p.secs} value={String(p.secs)}>
                    {p.label}
                  </option>
                ))}
                <option value="custom">自定义(分钟)</option>
              </select>
              {atPreset === 'custom' && (
                <input
                  type="number"
                  min={1}
                  max={1440}
                  value={atCustomMin}
                  onChange={(e) => setAtCustomMin(e.target.value)}
                  className="zt-input w-20 h-9 px-2 font-mono"
                />
              )}
            </div>
          </div>
          <div>
            <label htmlFor="mcp-rt" className="block font-medium mb-1">
              Refresh Token 有效期
            </label>
            <div className="flex gap-1.5">
              <select
                id="mcp-rt"
                value={rtPreset}
                onChange={(e) => setRtPreset(e.target.value)}
                className="zt-input flex-1 min-w-0 h-9 px-2.5"
              >
                {RT_PRESETS.map((p) => (
                  <option key={p.secs} value={String(p.secs)}>
                    {p.label}
                  </option>
                ))}
                <option value="custom">自定义(小时)</option>
              </select>
              {rtPreset === 'custom' && (
                <input
                  type="number"
                  min={1}
                  max={8760}
                  value={rtCustomHours}
                  onChange={(e) => setRtCustomHours(e.target.value)}
                  className="zt-input w-20 h-9 px-2 font-mono"
                />
              )}
            </div>
          </div>
        </div>

        <CapabilityPicker
          capabilities={effCaps}
          presets={effPresets}
          scopes={selectedScopes}
          onChangeScopes={setSelectedScopes}
          allowedNetworks={selectedNets}
          onChangeNetworks={setSelectedNets}
          networks={networks}
          mode="mcp"
        />

        <div className="flex justify-end">
          <button type="submit" disabled={loading} className="zt-btn-primary h-9 px-4">
            {loading ? '签发中…' : '签发 MCP 客户端 (AK / SK)'}
          </button>
        </div>
      </form>

      {/* Issued Client List */}
      <div className="space-y-2.5">
        <h3 className="font-semibold text-[var(--muted-foreground)]">
          已签发的 MCP 客户端（{clients.length}）
        </h3>
        {clients.length === 0 ? (
          <div className="text-[var(--muted-foreground)] py-6 text-center rounded-xl border border-[var(--card-border)]">
            暂无 MCP 授权
          </div>
        ) : (
          clients.map((c) => {
            const isEditing = editingId === c.id
            return (
              <div
                key={c.id}
                className="p-3.5 rounded-xl surface-subtle border border-[var(--card-border)]"
              >
                {isEditing ? (
                  <div className="space-y-3">
                    <input
                      value={editName}
                      onChange={(e) => setEditName(e.target.value)}
                      placeholder="名称"
                      className="zt-input w-full h-9 px-3"
                    />
                    <CapabilityPicker
                      capabilities={effCaps}
                      presets={effPresets}
                      scopes={editScopes}
                      onChangeScopes={setEditScopes}
                      allowedNetworks={editNets}
                      onChangeNetworks={setEditNets}
                      networks={networks}
                      compact
                      mode="mcp"
                    />
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <label className="flex items-center gap-1.5">
                          <span className="text-[var(--muted-foreground)]">AT(分)</span>
                          <input
                            type="number"
                            min={1}
                            max={1440}
                            value={editAtMin}
                            onChange={(e) => setEditAtMin(e.target.value)}
                            className="zt-input w-20 h-8 px-2 font-mono"
                          />
                        </label>
                        <label className="flex items-center gap-1.5">
                          <span className="text-[var(--muted-foreground)]">RT(时)</span>
                          <input
                            type="number"
                            min={1}
                            max={8760}
                            value={editRtHours}
                            onChange={(e) => setEditRtHours(e.target.value)}
                            className="zt-input w-20 h-8 px-2 font-mono"
                          />
                        </label>
                      </div>
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => setEditingId(null)}
                          className="zt-btn-outline h-8 px-3"
                        >
                          取消
                        </button>
                        <button
                          type="button"
                          disabled={loading}
                          onClick={() => onSaveEdit(c.id)}
                          className="zt-btn-primary h-8 px-3"
                        >
                          保存
                        </button>
                      </div>
                    </div>
                  </div>
                ) : (
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="font-semibold text-sm">{c.name}</span>
                        {c.active ? (
                          <span className="badge-success px-2 py-0.5 rounded-full">有效</span>
                        ) : c.disabledReason === 'idle_timeout' ? (
                          <span className="badge-warning px-2 py-0.5 rounded-full">
                            30天无访问已自动禁用
                          </span>
                        ) : (
                          <span className="badge-muted px-2 py-0.5 rounded-full">已吊销</span>
                        )}
                        {c.active && c.idleExpiresAt != null && (() => {
                          const remSecs = Math.max(0, c.idleExpiresAt - Math.floor(Date.now() / 1000))
                          const days = Math.floor(remSecs / 86400)
                          const hours = Math.max(1, Math.floor(remSecs / 3600))
                          const label = days >= 1 ? `闲置失效：剩 ${days} 天` : `闲置失效：剩 ${hours} 小时`
                          return (
                            <span
                              className={`${days < 5 ? 'badge-warning' : 'badge-muted'} px-2 py-0.5 rounded-full font-mono tabular-nums`}
                            >
                              {label}
                            </span>
                          )
                        })()}
                        <span className="font-mono text-[var(--muted-foreground)]">{c.ak}</span>
                        <button
                          type="button"
                          onClick={async () => {
                            const ok = await copyText(c.ak)
                            onToast(ok ? '已复制 AK' : '复制失败', ok ? 'success' : 'error')
                          }}
                          className="text-[var(--link)] hover:underline"
                        >
                          复制 AK
                        </button>
                      </div>
                      <CapabilityBadges
                        level={c.level}
                        preset={c.preset}
                        scopes={c.scopes}
                        allowedNetworks={c.allowedNetworks || []}
                        capabilities={effCaps}
                      />
                      <div className="text-[var(--muted-foreground)] font-mono pt-0.5">
                        AT {formatDuration(c.accessTtlSecs)} / RT {formatDuration(c.refreshTtlSecs)} · 有效令牌 {c.activeTokens} · 创建 {fmt(c.createdAt)} · 最后访问：{c.lastUsedAt ? fmt(c.lastUsedAt) : '从未访问'}
                      </div>
                      {!c.active && c.disabledReason === 'idle_timeout' && (
                        <div className="text-xs text-[var(--warning)]">
                          超过 30 天无访问已自动禁用{c.expiresAt ? `（${fmt(c.expiresAt)}）` : ''}，请重新签发 AK/SK 授权。
                        </div>
                      )}
                    </div>
                    {c.active && (
                      <div className="flex items-center gap-1.5 shrink-0">
                        <button
                          type="button"
                          onClick={() => startEdit(c)}
                          className="zt-btn-outline px-2.5 py-1"
                        >
                          配置
                        </button>
                        {c.activeTokens > 0 && (
                          <button
                            type="button"
                            onClick={async () => {
                              if (!window.confirm('确定踢出该授权下的所有已签发令牌？')) return
                              try {
                                const res = await revokeMcpClientTokens(c.id)
                                onToast(`已吊销 ${res.revoked} 条令牌`, 'warning')
                                await load()
                              } catch (ex) {
                                setErr(parseApiError(ex))
                              }
                            }}
                            className="px-2.5 py-1 rounded-lg badge-warning font-medium"
                          >
                            踢出令牌
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={async () => {
                            if (!window.confirm('确定永久吊销该 AK/SK 授权？其下所有令牌将立即失效。')) return
                            try {
                              await revokeMcpClient(c.id)
                              onToast('已吊销 AK/SK 授权', 'warning')
                              await load()
                            } catch (ex) {
                              setErr(parseApiError(ex))
                            }
                          }}
                          className="px-2.5 py-1 rounded-lg badge-error font-medium"
                        >
                          吊销
                        </button>
                      </div>
                    )}
                  </div>
                )}
              </div>
            )
          })
        )}
      </div>

      {/* One-time AK/SK reveal dialog */}
      <NativeDialog
        open={!!created}
        title="MCP AK / SK 已签发（SK 仅显示一次）"
        closeLabel="我已保存"
        onClose={() => setCreated(null)}
        maxWidthClass="w-[min(94vw,560px)]"
      >
        {created && (
          <div className="p-4 space-y-3 text-xs">
            <div className="p-3 rounded-xl surface-subtle border border-[var(--border)] space-y-2 font-mono break-all">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <span className="text-[var(--muted-foreground)] mr-2">AK:</span>
                  <span className="select-all">{created.ak}</span>
                </div>
                <button
                  type="button"
                  onClick={() => copyText(created.ak).then((ok) => onToast(ok ? '已复制 AK' : '复制失败', ok ? 'success' : 'error'))}
                  className="text-[var(--link)] font-sans shrink-0"
                >
                  复制
                </button>
              </div>
              <div className="flex items-start justify-between gap-2">
                <div>
                  <span className="text-[var(--muted-foreground)] mr-2">SK:</span>
                  <span className="select-all">{created.sk}</span>
                </div>
                <button
                  type="button"
                  onClick={() => copyText(created.sk).then((ok) => onToast(ok ? '已复制 SK' : '复制失败', ok ? 'success' : 'error'))}
                  className="text-[var(--link)] font-sans shrink-0"
                >
                  复制
                </button>
              </div>
            </div>
            <CapabilityBadges
              level={created.level}
              preset={created.preset}
              scopes={created.scopes}
              allowedNetworks={created.allowedNetworks || []}
              capabilities={effCaps}
            />
            <div className="text-[var(--muted-foreground)]">
              Access Token：{formatDuration(created.accessTtlSecs)} · Refresh Token：
              {formatDuration(created.refreshTtlSecs)}
            </div>
            <details>
              <summary className="cursor-pointer text-[var(--link)] hover:underline">
                查看 curl 接入示例
              </summary>
              <pre className="mt-2 p-3 rounded-xl bg-[var(--background)] border border-[var(--border)] font-mono text-[var(--code-foreground)] overflow-x-auto whitespace-pre-wrap break-all">
                {curlSnippet}
              </pre>
              <button
                type="button"
                onClick={() => copyText(curlSnippet).then((ok) => onToast(ok ? '已复制示例' : '复制失败', ok ? 'success' : 'error'))}
                className="mt-1.5 text-[var(--link)] hover:underline"
              >
                复制示例
              </button>
            </details>
          </div>
        )}
      </NativeDialog>
    </div>
  )
}

function ApiKeyManager({
  networks,
  capabilities,
  presets,
  onToast,
}: {
  networks: Network[]
  capabilities: CapabilityInfo[]
  presets: CapabilityPreset[]
  onToast: (text: string, kind?: ToastKind) => void
}) {
  const [keys, setKeys] = useState<ApiKey[]>([])
  const [name, setName] = useState('')
  const [selectedScopes, setSelectedScopes] = useState<string[]>(['obs:read'])
  const [selectedNets, setSelectedNets] = useState<string[]>([])
  const [issued, setIssued] = useState<ApiKeyIssued | null>(null)
  const [editingId, setEditingId] = useState<string | null>(null)
  const [editName, setEditName] = useState('')
  const [editScopes, setEditScopes] = useState<string[]>(['obs:read'])
  const [editNets, setEditNets] = useState<string[]>([])
  const [loading, setLoading] = useState(false)
  const [err, setErr] = useState('')

  const load = async () => {
    try {
      setKeys(await fetchApiKeys())
    } catch (e) {
      setErr(parseApiError(e))
    }
  }
  useEffect(() => {
    load()
  }, [])

  const fmt = (t: number | null) => (t ? new Date(t * 1000).toLocaleString() : '从未')

  const onCreate = async (e: React.FormEvent) => {
    e.preventDefault()
    setErr('')
    if (selectedScopes.length === 0) {
      setErr('请至少勾选一项能力权限')
      return
    }
    setLoading(true)
    try {
      const k = await createApiKey({
        name,
        scopes: selectedScopes,
        allowedNetworks: selectedNets,
      })
      setIssued(k)
      setName('')
      onToast('已生成新的 REST API 密钥', 'success')
      await load()
    } catch (ex) {
      setErr(parseApiError(ex))
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="space-y-5 text-xs">
      <p className="text-[var(--muted-foreground)] leading-relaxed">
        用于外部程序通过 <code className="font-mono px-1 rounded surface-subtle">Authorization: Bearer</code> 调用{' '}
        <code className="font-mono px-1 rounded surface-subtle">api/controller/**</code>；遵循 L1–L4 能力组合与网络白名单（禁止访问 <code className="font-mono">/config</code>）。
      </p>

      {err && (
        <div role="alert" className="badge-error px-3 py-2 rounded-lg">
          {err}
        </div>
      )}

      <form onSubmit={onCreate} className="space-y-4 p-4 rounded-xl surface-subtle border border-[var(--card-border)]">
        <div className="max-w-md">
          <label htmlFor="api-key-name" className="block font-medium mb-1">
            密钥名称
          </label>
          <input
            id="api-key-name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="例如：HomeAssistant / Terraform"
            className="zt-input w-full h-9 px-3"
          />
        </div>
        <CapabilityPicker
          capabilities={capabilities}
          presets={presets}
          scopes={selectedScopes}
          onChangeScopes={setSelectedScopes}
          allowedNetworks={selectedNets}
          onChangeNetworks={setSelectedNets}
          networks={networks}
          mode="rest"
        />
        <div className="flex justify-end">
          <button type="submit" disabled={loading} className="zt-btn-primary h-9 px-4">
            {loading ? '生成中…' : '生成 REST API 密钥'}
          </button>
        </div>
      </form>

      <div className="space-y-2.5">
        <h3 className="font-semibold text-[var(--muted-foreground)]">API 密钥列表（{keys.length}）</h3>
        {keys.length === 0 ? (
          <div className="text-[var(--muted-foreground)] py-6 text-center rounded-xl border border-[var(--card-border)]">
            暂无密钥
          </div>
        ) : (
          keys.map((k) => {
            const isEditing = editingId === k.id
            return (
              <div
                key={k.id}
                className="p-3.5 rounded-xl surface-subtle border border-[var(--card-border)]"
              >
                {isEditing ? (
                  <div className="space-y-3">
                    <input
                      value={editName}
                      onChange={(e) => setEditName(e.target.value)}
                      className="zt-input w-full h-9 px-3"
                    />
                    <CapabilityPicker
                      capabilities={capabilities}
                      presets={presets}
                      scopes={editScopes}
                      onChangeScopes={setEditScopes}
                      allowedNetworks={editNets}
                      onChangeNetworks={setEditNets}
                      networks={networks}
                      compact
                      mode="rest"
                    />
                    <div className="flex justify-end gap-2">
                      <button
                        type="button"
                        onClick={() => setEditingId(null)}
                        className="zt-btn-outline h-8 px-3"
                      >
                        取消
                      </button>
                      <button
                        type="button"
                        disabled={loading}
                        onClick={async () => {
                          if (editScopes.length === 0) {
                            setErr('请至少勾选一项能力权限')
                            return
                          }
                          setLoading(true)
                          try {
                            await updateApiKey(k.id, {
                              name: editName.trim(),
                              scopes: editScopes,
                              allowedNetworks: editNets,
                            })
                            setEditingId(null)
                            onToast('已更新 API 密钥配置', 'success')
                            await load()
                          } catch (ex) {
                            setErr(parseApiError(ex))
                          } finally {
                            setLoading(false)
                          }
                        }}
                        className="zt-btn-primary h-8 px-3"
                      >
                        保存
                      </button>
                    </div>
                  </div>
                ) : (
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="font-semibold text-sm">{k.name}</span>
                        <span
                          className={`${k.status === 'active' ? 'badge-success' : 'badge-muted'} px-2 py-0.5 rounded-full`}
                        >
                          {k.status === 'active' ? '有效' : '已禁用'}
                        </span>
                        <span className="font-mono text-[var(--muted-foreground)]">
                          {k.prefix}…
                        </span>
                      </div>
                      <CapabilityBadges
                        level={k.level || 'L4'}
                        preset={k.preset ?? null}
                        scopes={k.scopes || []}
                        allowedNetworks={k.allowedNetworks || []}
                        capabilities={capabilities}
                      />
                      <div className="text-[var(--muted-foreground)] font-mono pt-0.5">
                        创建 {fmt(k.created_at)} · 创建人 {k.created_by || '—'}
                        {k.last_used_at ? ` · 最近 ${fmt(k.last_used_at)}` : ''}
                      </div>
                    </div>
                    {k.status === 'active' && (
                      <div className="flex items-center gap-1.5 shrink-0">
                        <button
                          type="button"
                          onClick={() => {
                            setEditingId(k.id)
                            setEditName(k.name)
                            setEditScopes([...(k.scopes || ['obs:read'])])
                            setEditNets([...(k.allowedNetworks || [])])
                            setErr('')
                          }}
                          className="zt-btn-outline px-2.5 py-1"
                        >
                          配置
                        </button>
                        <button
                          type="button"
                          onClick={async () => {
                            if (!window.confirm('确定吊销该 API 密钥？')) return
                            try {
                              await revokeApiKey(k.id)
                              onToast('已吊销 API 密钥', 'warning')
                              await load()
                            } catch (ex) {
                              setErr(parseApiError(ex))
                            }
                          }}
                          className="px-2.5 py-1 rounded-lg badge-error font-medium"
                        >
                          吊销
                        </button>
                      </div>
                    )}
                  </div>
                )}
              </div>
            )
          })
        )}
      </div>

      <NativeDialog
        open={!!issued}
        title="REST API 密钥已生成（仅显示一次）"
        closeLabel="我已保存"
        onClose={() => setIssued(null)}
        maxWidthClass="w-[min(94vw,480px)]"
      >
        {issued && (
          <div className="p-4 space-y-3 text-xs">
            <div className="p-3 rounded-xl surface-subtle border border-[var(--border)] flex items-start justify-between gap-2 font-mono break-all">
              <span className="select-all">{issued.key}</span>
              <button
                type="button"
                onClick={() => copyText(issued.key).then((ok) => onToast(ok ? '已复制 API 密钥' : '复制失败', ok ? 'success' : 'error'))}
                className="text-[var(--link)] font-sans shrink-0"
              >
                复制
              </button>
            </div>
            <CapabilityBadges
              level={issued.level}
              preset={issued.preset}
              scopes={issued.scopes}
              allowedNetworks={issued.allowedNetworks || []}
              capabilities={capabilities}
            />
          </div>
        )}
      </NativeDialog>
    </div>
  )
}

function PasskeyManager({ onToast }: { onToast: (text: string, kind?: ToastKind) => void }) {
  const [items, setItems] = useState<PasskeyItem[]>([])
  const [caps, setCaps] = useState<PasskeyCapabilities | null>(null)
  const [newName, setNewName] = useState('')
  const [editingId, setEditingId] = useState<string | null>(null)
  const [editingName, setEditingName] = useState('')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')

  const load = async (syncSignal = true) => {
    try {
      const data = await fetchPasskeys()
      setItems(data.credentials)
      if (syncSignal) {
        await signalAllAcceptedCredentials(
          data.rpId,
          data.userId,
          data.credentials.map((c) => c.id),
        )
      }
    } catch (e) {
      setErr(parseApiError(e))
    }
  }

  useEffect(() => {
    load(true)
    detectPasskeyCapabilities().then(setCaps)
  }, [])

  const fmt = (t: number | null) => (t ? new Date(t * 1000).toLocaleString() : '从未')

  const onAdd = async () => {
    setBusy(true)
    setErr('')
    try {
      const res = await registerPasskey({ name: newName })
      if (!res.ok) {
        if (!res.cancelled && res.error) setErr(res.error)
        return
      }
      setNewName('')
      onToast('已添加新通行密钥', 'success')
      await load(true)
    } finally {
      setBusy(false)
    }
  }

  const onSaveRename = async (id: string) => {
    const trimmed = editingName.trim()
    if (!trimmed) {
      setErr('名称不能为空')
      return
    }
    setBusy(true)
    setErr('')
    try {
      await renamePasskey(id, trimmed)
      setEditingId(null)
      setEditingName('')
      onToast('已更新通行密钥名称', 'success')
      await load(false)
    } catch (e) {
      setErr(parseApiError(e))
    } finally {
      setBusy(false)
    }
  }

  const onDelete = async (id: string) => {
    if (items.length <= 1) return
    if (!window.confirm('确定移除这把通行密钥？')) return
    setBusy(true)
    setErr('')
    try {
      await deletePasskey(id)
      onToast('已移除通行密钥', 'warning')
      await load(true)
    } catch (e) {
      setErr(parseApiError(e))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="space-y-4 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-[var(--muted-foreground)] leading-relaxed">
          支持 Touch ID / Face ID / Windows Hello 与外部 FIDO2 硬件密钥（如 YubiKey）。建议至少保留两把防丢失。
        </p>
        <span className="badge-muted px-2 py-0.5 rounded-full font-mono">{items.length} 把</span>
      </div>

      {err && (
        <div role="alert" className="badge-error px-3 py-2 rounded-lg">
          {err}
        </div>
      )}

      {caps && !caps.supported ? (
        <div className="badge-warning rounded-xl px-3.5 py-2.5">
          当前访问环境不支持创建 Passkey，请通过已配置 HTTPS 的域名打开控制台。
        </div>
      ) : (
        <div className="flex flex-wrap sm:flex-nowrap gap-2">
          <input
            value={newName}
            onChange={(e) => setNewName(e.target.value)}
            placeholder="备注名称（可选，如 YubiKey 5C）"
            className="zt-input flex-1 min-w-[180px] h-9 px-3"
          />
          <button
            type="button"
            disabled={busy}
            onClick={onAdd}
            className="zt-btn-primary h-9 px-4 shrink-0"
          >
            {busy ? '等待验证…' : '添加新 Passkey'}
          </button>
        </div>
      )}

      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
        {items.length === 0 && (
          <div className="text-[var(--muted-foreground)] py-4">暂无通行密钥</div>
        )}
        {items.map((k) => {
          const info = lookupAaguid(k.aaguid)
          const isSynced = k.deviceType === 'multiDevice' || k.backedUp
          const isEditing = editingId === k.id
          return (
            <div
              key={k.id}
              className="p-3.5 rounded-xl surface-subtle border border-[var(--card-border)] flex items-start gap-3"
            >
              <PasskeyProviderIcon type={info.iconType} />
              <div className="min-w-0 flex-1 space-y-1">
                {isEditing ? (
                  <div className="flex items-center gap-1.5">
                    <input
                      value={editingName}
                      onChange={(e) => setEditingName(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') onSaveRename(k.id)
                        if (e.key === 'Escape') setEditingId(null)
                      }}
                      autoFocus
                      className="zt-input flex-1 min-w-0 h-8 px-2"
                    />
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => onSaveRename(k.id)}
                      className="text-[var(--link)] shrink-0"
                    >
                      保存
                    </button>
                    <button
                      type="button"
                      onClick={() => setEditingId(null)}
                      className="text-[var(--muted-foreground)] shrink-0"
                    >
                      取消
                    </button>
                  </div>
                ) : (
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="font-semibold text-sm truncate">{k.name}</span>
                    <span className={`${isSynced ? 'badge-primary' : 'badge-muted'} px-2 py-0.5 rounded-full`}>
                      {isSynced ? '同步' : '硬件/本机'}
                    </span>
                  </div>
                )}
                <div className="text-[var(--muted-foreground)]">{info.label}</div>
                <div className="text-[var(--muted-foreground)] font-mono">
                  添加 {fmt(k.registeredAt)} · 最近 {fmt(k.lastUsedAt)}
                </div>
                {!isEditing && (
                  <div className="flex items-center gap-2 pt-1">
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => {
                        setEditingId(k.id)
                        setEditingName(k.name)
                      }}
                      className="text-[var(--link)] hover:underline"
                    >
                      重命名
                    </button>
                    <button
                      type="button"
                      disabled={busy || items.length <= 1}
                      title={items.length <= 1 ? '至少保留一把通行密钥' : '删除该通行密钥'}
                      onClick={() => onDelete(k.id)}
                      className="text-[var(--error)] hover:underline disabled:opacity-40 disabled:cursor-not-allowed"
                    >
                      {items.length <= 1 ? '至少保留一把' : '删除'}
                    </button>
                  </div>
                )}
              </div>
            </div>
          )
        })}
      </div>
    </div>
  )
}

export function SecurityView({
  networks,
  controller,
  authUser,
  onUserUpdated,
  onLogout,
  onToast,
}: {
  networks: Network[]
  controller: ControllerStatus
  authUser: AuthUser | null
  onUserUpdated: (user: AuthUser) => void
  onLogout: () => void
  onToast: (text: string, kind?: ToastKind) => void
}) {
  const [tab, setTab] = useState<SecurityTab>('mcp')
  const [capabilities, setCapabilities] = useState<CapabilityInfo[]>([])
  const [presets, setPresets] = useState<CapabilityPreset[]>([])
  const [displayDraft, setDisplayDraft] = useState(
    authUser?.displayName || authUser?.name || '管理员',
  )
  const [savingUser, setSavingUser] = useState(false)

  useEffect(() => {
    if (authUser) setDisplayDraft(authUser.displayName || authUser.name || '管理员')
  }, [authUser?.displayName, authUser?.name])

  useEffect(() => {
    fetchCapabilities()
      .then((d) => {
        setCapabilities(d.capabilities)
        setPresets(d.presets)
      })
      .catch(() => {
        /* McpClientManager will also fetch capabilities */
      })
  }, [])

  const saveDisplayName = async () => {
    if (!authUser) return
    const trimmed = displayDraft.trim()
    if (!trimmed) {
      setDisplayDraft(authUser.displayName || authUser.name)
      return
    }
    setSavingUser(true)
    try {
      const updated = await updateAdminUser(authUser.name, trimmed)
      await signalCurrentUserDetails(updated.rpId, updated.userId, updated.name, updated.displayName)
      onUserUpdated({
        ...authUser,
        id: updated.userId,
        name: updated.name,
        displayName: updated.displayName,
        rpId: updated.rpId,
      })
      onToast('管理员显示名称已更新', 'success')
    } catch (e) {
      onToast(`更新失败：${parseApiError(e)}`, 'error')
      setDisplayDraft(authUser.displayName || authUser.name)
    } finally {
      setSavingUser(false)
    }
  }

  return (
    <div className="bg-[var(--card)] border border-[var(--border)] rounded-xl overflow-hidden">
      <div className="px-4 pt-4 border-b border-[var(--border)] space-y-2">
        <div>
          <h2 className="text-sm font-semibold">授权与安全中心</h2>
          <p className="text-xs text-[var(--muted-foreground)] mt-0.5">
            集中管理 MCP 智能体（AK/SK）、REST API 密钥、Passkey 通行密钥与系统外观设置。
          </p>
        </div>
        <TabList<SecurityTab>
          ariaLabel="授权与安全分类"
          value={tab}
          onChange={setTab}
          tabs={[
            { id: 'mcp', label: 'MCP 智能体 (AK/SK)' },
            { id: 'apikeys', label: 'REST API 密钥' },
            { id: 'passkey', label: 'Passkey 通行密钥' },
            { id: 'system', label: '系统常规' },
          ]}
        />
      </div>

      <div className="p-4">
        {tab === 'mcp' && (
          <McpClientManager
            networks={networks}
            capabilities={capabilities}
            presets={presets}
            onToast={onToast}
          />
        )}
        {tab === 'apikeys' && (
          <ApiKeyManager
            networks={networks}
            capabilities={capabilities}
            presets={presets}
            onToast={onToast}
          />
        )}
        {tab === 'passkey' && <PasskeyManager onToast={onToast} />}
        {tab === 'system' && (
          <div className="space-y-4 max-w-2xl text-xs">
            <div>
              <label htmlFor="sys-admin-name" className="block font-medium mb-1">
                管理员显示名称
              </label>
              <div className="flex gap-2">
                <input
                  id="sys-admin-name"
                  value={displayDraft}
                  disabled={savingUser || !authUser}
                  onChange={(e) => setDisplayDraft(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') saveDisplayName()
                  }}
                  className="zt-input flex-1 h-9 px-3"
                />
                <button
                  type="button"
                  disabled={savingUser || !authUser}
                  onClick={saveDisplayName}
                  className="zt-btn-primary h-9 px-4 shrink-0"
                >
                  保存
                </button>
              </div>
            </div>

            <div>
              <div className="font-medium mb-1.5">界面主题</div>
              <div className="max-w-xs">
                <ThemeSelector />
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
              <div className="p-3 rounded-xl surface-subtle border border-[var(--card-border)]">
                <div className="text-[var(--muted-foreground)]">当前登录密钥</div>
                <div className="font-medium mt-1 truncate">{authUser?.passkeyName || '—'}</div>
              </div>
              <div className="p-3 rounded-xl surface-subtle border border-[var(--card-border)]">
                <div className="text-[var(--muted-foreground)]">WebAuthn RP ID</div>
                <div className="font-mono font-medium mt-1">{authUser?.rpId || '—'}</div>
              </div>
              <div className="p-3 rounded-xl surface-subtle border border-[var(--card-border)]">
                <div className="text-[var(--muted-foreground)]">控制器地址</div>
                <div className="font-mono font-medium mt-1">{controller.address || '—'}</div>
              </div>
              <div className="p-3 rounded-xl surface-subtle border border-[var(--card-border)]">
                <div className="text-[var(--muted-foreground)]">控制器 API / 高危防护</div>
                <div className="font-mono font-medium mt-1">
                  {controller.apiVersion ? `v${controller.apiVersion}` : '—'} · /config 已硬拦截
                </div>
              </div>
            </div>

            <div className="pt-3 border-t border-[var(--border)] flex justify-end">
              <button
                type="button"
                onClick={onLogout}
                className="h-9 px-4 rounded-lg badge-error font-medium"
              >
                退出登录
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
