export type PeerStatus = 'online' | 'offline' | 'relay'

export interface Member {
  id: string // ZeroTier address (10-hex)
  name: string // friendly name
  authorized: boolean
  ipAssignments: string[] // IPv4 and/or IPv6
  bridge: boolean // activeBridge
  autoAssign: boolean // !noAutoAssignIps
  status: PeerStatus // derived from /peer
  lastSeen: number // epoch ms
  version: string // ZeroTier client version, e.g. '1.14.2'
  latency: number | null // ms, null when offline/unknown
  preferredPath: string
  activePathCount: number
  isBonded: boolean
  authenticationExpiryTime: number // epoch ms, 0 = permanent
  tags: [number, number][]
  capabilities: number[]
  identity: string
  creationTime: number // epoch ms
  lastAuthorizedTime: number // epoch ms
  lastDeauthorizedTime: number // epoch ms
}

export type AuthFilter = 'unauth' | 'auth'
export type SortKey = 'ip' | 'name' | 'status' | 'latency' | 'lastSeen' | 'version'

export function isValidNodeId(s?: string): boolean {
  return !!s && /^[0-9a-f]{10}$/i.test(s.trim())
}

export function isValidNwid(s?: string): boolean {
  return !!s && /^[0-9a-f]{16}$/i.test(s.trim())
}

export function ipToNumber(ip?: string): number {
  if (!ip) return Number.MAX_SAFE_INTEGER // no ip -> sorts last
  const parts = ip.split('.').map(Number)
  if (parts.length !== 4 || parts.some(Number.isNaN)) return Number.MAX_SAFE_INTEGER
  return (((parts[0] << 24) + (parts[1] << 16) + (parts[2] << 8) + parts[3]) >>> 0) || Number.MAX_SAFE_INTEGER
}

export function statusColor(s: PeerStatus): string {
  return s === 'online' ? 'var(--success)' : s === 'relay' ? 'var(--warning)' : 'var(--muted-foreground)'
}

export function statusLabel(s: PeerStatus): string {
  return s === 'online' ? '在线' : s === 'relay' ? '中继' : '离线'
}

export type Group = 'unauth' | 'pending' | 'assigned'
export function memberGroup(m: Member): Group {
  if (!m.authorized) return 'unauth'
  return m.ipAssignments.length > 0 ? 'assigned' : 'pending'
}

export function isNamed(m: Member): boolean {
  return m.name.trim().length > 0
}

export function displayName(m: Member): string {
  return isNamed(m) ? m.name : m.id
}

export function isControllerMember(m: Member, controllerAddress: string): boolean {
  return !!controllerAddress && m.id.toLowerCase() === controllerAddress.toLowerCase()
}

const STATUS_RANK: Record<PeerStatus, number> = {
  online: 0,
  relay: 1,
  offline: 2,
}

export function sortMembers(list: Member[], key: SortKey, asc = true): Member[] {
  const dir = asc ? 1 : -1
  return [...list].sort((a, b) => {
    let r = 0
    if (key === 'ip') {
      r = ipToNumber(a.ipAssignments[0]) - ipToNumber(b.ipAssignments[0])
    } else if (key === 'name') {
      r = displayName(a).localeCompare(displayName(b), 'zh')
    } else if (key === 'status') {
      r = STATUS_RANK[a.status] - STATUS_RANK[b.status]
      if (r === 0) r = (a.latency ?? 99999) - (b.latency ?? 99999)
    } else if (key === 'latency') {
      r = (a.latency ?? 99999) - (b.latency ?? 99999)
    } else if (key === 'version') {
      const av = (a.version || '').trim()
      const bv = (b.version || '').trim()
      r = av.localeCompare(bv, undefined, { numeric: true })
      if (av === '' && bv !== '') r = 1
      else if (av !== '' && bv === '') r = -1
    } else {
      r = b.lastSeen - a.lastSeen
    }
    if (r === 0) r = displayName(a).localeCompare(displayName(b), 'zh')
    return r * dir
  })
}

export function isValidIpv4(ip?: string): boolean {
  if (!ip) return false
  const p = ip.trim().split('.')
  if (p.length !== 4) return false
  return p.every((n) => /^\d{1,3}$/.test(n) && Number(n) >= 0 && Number(n) <= 255)
}

export function isValidIpv6(ip?: string): boolean {
  if (!ip) return false
  const s = ip.trim()
  if (!s.includes(':') || s.includes(':::')) return false
  if (!/^[0-9a-fA-F:]+$/.test(s)) return false
  const halves = s.split('::')
  if (halves.length > 2) return false
  const left = halves[0] ? halves[0].split(':') : []
  const right = halves[1] ? halves[1].split(':') : []
  if (halves.length === 1 && left.length !== 8) return false
  if (halves.length === 2 && left.length + right.length >= 8) return false
  return [...left, ...right].every((g) => g.length >= 1 && g.length <= 4)
}

export function isValidIp(ip?: string): boolean {
  return isValidIpv4(ip) || isValidIpv6(ip)
}

export function ipInUse(ip: string, list: Member[], exceptId?: string): boolean {
  const norm = ip.trim().toLowerCase()
  return list.some(
    (m) => m.id !== exceptId && m.ipAssignments.some((x) => x.toLowerCase() === norm),
  )
}

export function ipInPool(ip: string, net?: Network): boolean {
  if (!isValidIpv4(ip)) return true
  if (!net || !net.ipPool || net.ipPool.length === 0) return true
  const v = ipToNumber(ip)
  if (v === Number.MAX_SAFE_INTEGER) return false
  return net.ipPool.some((r) => {
    const s = ipToNumber(r.start)
    const e = ipToNumber(r.end)
    if (s === Number.MAX_SAFE_INTEGER || e === Number.MAX_SAFE_INTEGER) return false
    return v >= s && v <= e
  })
}

export function ipPoolCapacity(net?: Network): number {
  if (!net || !net.ipPool || net.ipPool.length === 0) return 0
  let total = 0
  for (const r of net.ipPool) {
    const s = ipToNumber(r.start)
    const e = ipToNumber(r.end)
    if (s !== Number.MAX_SAFE_INTEGER && e !== Number.MAX_SAFE_INTEGER && e >= s) {
      total += Math.min(e - s + 1, 16_777_216)
    }
  }
  return total
}

export function poolText(net?: Network): string {
  if (!net || !net.ipPool || net.ipPool.length === 0) return '未配置 IP 池'
  return net.ipPool.map((r) => (r.start === r.end ? r.start : `${r.start}–${r.end}`)).join('、')
}

export function nextFreeIp(list: Member[], net?: Network): string {
  const startStr = net?.ipPool[0]?.start ?? '10.147.18.1'
  const endStr = net?.ipPool[0]?.end ?? ''
  const used = new Set(list.flatMap((m) => m.ipAssignments))
  const s = ipToNumber(startStr)
  const e = ipToNumber(endStr)
  if (s !== Number.MAX_SAFE_INTEGER && e !== Number.MAX_SAFE_INTEGER && e >= s) {
    const limit = Math.min(e, s + 1024)
    for (let v = s; v <= limit; v += 1) {
      const candidate = `${(v >>> 24) & 255}.${(v >>> 16) & 255}.${(v >>> 8) & 255}.${v & 255}`
      if (candidate.endsWith('.0') || candidate.endsWith('.255')) continue
      if (!used.has(candidate)) return candidate
    }
  }
  const subnet = startStr.split('.').slice(0, 3).join('.')
  for (let i = 2; i <= 254; i += 1) {
    const ip = `${subnet}.${i}`
    if (!used.has(ip)) return ip
  }
  return `${subnet}.254`
}

// ---- Network (mirrors ZeroTier /controller/network/:nwid) ----
export type V4Mode = 'zt' | 'none'
export interface V6AssignMode {
  '6plane': boolean
  rfc4193: boolean
  zt: boolean
}
export interface IpRange {
  id: string
  start: string
  end: string
}
export interface Route {
  id: string
  target: string // CIDR, e.g. 0.0.0.0/0
  via: string // gateway IP, optional
}
export interface DnsConfig {
  domain: string
  servers: string[]
}
export interface Network {
  id: string // nwid (16-hex)
  name: string
  private: boolean
  v4AssignMode: V4Mode
  v6AssignMode: V6AssignMode
  ipPool: IpRange[]
  routes: Route[]
  dns: DnsConfig | null
  mtu: number
  enableBroadcast: boolean
  multicastLimit: number
  relays: unknown[]
  authTokens: Record<string, unknown> | null
  rules: Record<string, unknown>[]
  capabilities: Record<string, unknown>[]
  tags: Record<string, unknown>[]
}

let _uid = 100
export function uid(prefix = 'n'): string {
  _uid += 1
  return `${prefix}${_uid}`
}

export function countByNetwork(
  _net: Network,
  members: Member[],
): { total: number; authorized: number; online: number; pending: number } {
  const total = members.length
  const authorized = members.filter((m) => m.authorized).length
  const online = members.filter((m) => m.authorized && m.status !== 'offline').length
  const pending = members.filter((m) => !m.authorized).length
  return { total, authorized, online, pending }
}

export function newNetworkDraft(opts?: {
  name?: string
  private?: boolean
  cidr?: string
}): Network {
  const cidr = opts?.cidr || '10.147.20.0/24'
  const base = cidr.split('/')[0].split('.').slice(0, 3).join('.')
  return {
    id: '',
    name: opts?.name?.trim() || '新网络',
    private: opts?.private ?? true,
    v4AssignMode: 'zt',
    v6AssignMode: { '6plane': false, rfc4193: true, zt: false },
    ipPool: [{ id: uid('p'), start: `${base}.10`, end: `${base}.240` }],
    routes: [{ id: uid('r'), target: cidr, via: '' }],
    dns: null,
    mtu: 2800,
    enableBroadcast: true,
    multicastLimit: 32,
    relays: [],
    authTokens: null,
    rules: [{ type: 'ACTION_ACCEPT' }],
    capabilities: [],
    tags: [],
  }
}

// ============================================================================
// 真实后端对接层：所有取数 / 写入均经后端相对路径 api/controller/** 反向代理到
// 宿主机 ZeroTier 控制器与本机节点（会话保护 + X-ZT1-Auth 注入由后端完成）。
// ============================================================================
export const API_BASE = 'api/controller'

export async function apiFetch(path: string, init?: RequestInit): Promise<Response> {
  const r = await fetch(API_BASE + path, { credentials: 'include', ...init })
  if (!r.ok) {
    const text = await r.text().catch(() => `HTTP ${r.status}`)
    throw new Error(text || `HTTP ${r.status}`)
  }
  return r
}

// ---- 能力分级元数据（L1–L4 / 6 项可组合能力，供 API Key 与 MCP 共用） ----
export interface CapabilityInfo {
  id: string
  level: string
  name: string
  risk: 'low' | 'medium' | 'high' | 'critical' | string
  description: string
  tools: string[]
  restRoutes: string[]
}
export interface CapabilityPreset {
  id: string
  level: string
  name: string
  description: string
  scopes: string[]
}
export interface CapabilitiesResp {
  capabilities: CapabilityInfo[]
  presets: CapabilityPreset[]
}
export async function fetchCapabilities(): Promise<CapabilitiesResp> {
  const r = await fetch('api/auth/capabilities', { credentials: 'include' })
  if (!r.ok) throw new Error(await r.text())
  return (await r.json()) as CapabilitiesResp
}

// ---- API Key 管理（控制台自身鉴权，不走 api/controller 代理） ----
export interface ApiKey {
  id: string
  name: string
  prefix: string
  scopes: string[]
  level: string
  preset: string | null
  allowedNetworks: string[]
  status: string
  created_at: number
  expires_at: number | null
  created_by: string
  last_used_at: number | null
  active: boolean
}
export interface ApiKeyIssued {
  id: string
  name: string
  prefix: string
  key: string
  scopes: string[]
  level: string
  preset: string | null
  allowedNetworks: string[]
  created_at: number
}
export async function fetchApiKeys(): Promise<ApiKey[]> {
  const r = await fetch('api/auth/api-keys', { credentials: 'include' })
  if (!r.ok) throw new Error(await r.text())
  return (await r.json()) as ApiKey[]
}
export async function createApiKey(
  req: string | { name: string; scopes?: string[]; allowedNetworks?: string[] },
): Promise<ApiKeyIssued> {
  const body = typeof req === 'string' ? { name: req } : req
  const r = await fetch('api/auth/api-keys', {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  if (!r.ok) throw new Error(await r.text())
  return (await r.json()) as ApiKeyIssued
}
export async function updateApiKey(
  id: string,
  req: { name?: string; scopes?: string[]; allowedNetworks?: string[] },
): Promise<ApiKey> {
  const r = await fetch(`api/auth/api-keys/${encodeURIComponent(id)}`, {
    method: 'PUT',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(req),
  })
  if (!r.ok) throw new Error(await r.text())
  return (await r.json()) as ApiKey
}
export async function revokeApiKey(id: string): Promise<void> {
  const r = await fetch(`api/auth/api-keys/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    credentials: 'include',
  })
  if (!r.ok) throw new Error(await r.text())
}

// ---- MCP 智能体授权（AK/SK + Refresh Token TTL + 能力组合，仅会话可管理） ----
export interface McpClient {
  id: string
  name: string
  ak: string
  skPrefix: string
  scopes: string[]
  level: string
  preset: string | null
  allowedNetworks: string[]
  accessTtlSecs: number
  refreshTtlSecs: number
  status: string
  active: boolean
  activeTokens: number
  createdAt: number
  expiresAt: number | null
  createdBy: string
  lastUsedAt: number | null
  idleTimeoutSecs?: number
  idleExpiresAt?: number | null
  disabledReason?: string | null
}
export interface McpClientCreated extends McpClient {
  sk: string
}
export interface McpClientListResp {
  mcpUrl: string
  tokenUrl: string
  refreshUrl: string
  revokeUrl: string
  capabilities: CapabilityInfo[]
  presets: CapabilityPreset[]
  clients: McpClient[]
}
export async function fetchMcpClients(): Promise<McpClientListResp> {
  const r = await fetch('api/auth/mcp-clients', { credentials: 'include' })
  if (!r.ok) throw new Error(await r.text())
  return (await r.json()) as McpClientListResp
}
export async function createMcpClient(req: {
  name: string
  scopes: string[]
  allowedNetworks?: string[]
  accessTtlSecs: number
  refreshTtlSecs: number
}): Promise<McpClientCreated> {
  const r = await fetch('api/auth/mcp-clients', {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(req),
  })
  if (!r.ok) throw new Error(await r.text())
  return (await r.json()) as McpClientCreated
}
export async function updateMcpClient(
  id: string,
  req: {
    name?: string
    scopes?: string[]
    allowedNetworks?: string[]
    accessTtlSecs?: number
    refreshTtlSecs?: number
  },
): Promise<McpClient> {
  const r = await fetch(`api/auth/mcp-clients/${encodeURIComponent(id)}`, {
    method: 'PUT',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(req),
  })
  if (!r.ok) throw new Error(await r.text())
  return (await r.json()) as McpClient
}
export async function revokeMcpClientTokens(id: string): Promise<{ ok: boolean; revoked: number }> {
  const r = await fetch(`api/auth/mcp-clients/${encodeURIComponent(id)}/revoke-tokens`, {
    method: 'POST',
    credentials: 'include',
  })
  if (!r.ok) throw new Error(await r.text())
  return (await r.json()) as { ok: boolean; revoked: number }
}
export async function revokeMcpClient(id: string): Promise<void> {
  const r = await fetch(`api/auth/mcp-clients/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    credentials: 'include',
  })
  if (!r.ok) throw new Error(await r.text())
}

// ---- Node / Peer / Moon / HostNetwork / Metrics ----
export interface PeerPath {
  address: string
  active: boolean
  expired: boolean
  preferred: boolean
  lastReceive: number
  lastSend: number
}

export interface PeerDetail {
  address: string
  version: string
  role: string
  latency: number
  tunneled: boolean
  isBonded: boolean
  paths: PeerPath[]
  status: PeerStatus
  lastSeen: number // epoch seconds
  preferredPath: string
  activePathCount: number
}

export interface PeerInfo {
  lastSeen: number // epoch seconds
  version?: string
  relay?: boolean
  latency: number | null
  preferredPath: string
  activePathCount: number
  isBonded: boolean
}

export interface NodeStatus {
  address: string
  online: boolean
  version: string
  tcpFallbackActive: boolean
  planetWorldId: number | string
  clock: number
  health: Record<string, unknown> | null
}

export interface MoonInfo {
  id: string
  roots: { identity?: string; stableEndpoints?: string[] }[]
  timestamp?: number
  waiting?: boolean
}

export interface HostNetwork {
  id: string
  name: string
  status: string
  type: string
  portDeviceName: string
  assignedAddresses: string[]
  allowManaged: boolean
  allowGlobal: boolean
  allowDefault: boolean
  allowDNS: boolean
  bridge: boolean
}

export interface MetricsResult {
  available: boolean
  status?: number
  note?: string
  scalars: Record<string, number>
  totals: Record<string, number>
  raw?: string
}

// ---- 控制器原始结构 ----
interface ZTMemberRaw {
  id?: string
  address?: string
  name?: string
  authorized?: boolean
  ipAssignments?: string[]
  activeBridge?: boolean
  noAutoAssignIps?: boolean
  lastSeen?: number
  vMajor?: number
  vMinor?: number
  vRev?: number
  authenticationExpiryTime?: number
  tags?: [number, number][]
  capabilities?: number[]
  identity?: string
  creationTime?: number
  lastAuthorizedTime?: number
  lastDeauthorizedTime?: number
}

interface ZTNetworkRaw {
  id?: string
  nwid?: string
  name?: string
  private?: boolean
  ipAssignmentPools?: { ipRangeStart?: string; ipRangeEnd?: string }[]
  routes?: { target?: string; via?: string | null }[]
  dns?: { domain?: string; servers?: string[] } | null
  v4AssignMode?: Record<string, boolean>
  v6AssignMode?: Record<string, boolean>
  mtu?: number
  enableBroadcast?: boolean
  multicastLimit?: number
  relays?: unknown[]
  authTokens?: Record<string, unknown> | null
  rules?: Record<string, unknown>[]
  capabilities?: Record<string, unknown>[]
  tags?: Record<string, unknown>[]
}

function mapV4Mode(m?: Record<string, boolean>): V4Mode {
  return m && m.zt ? 'zt' : 'none'
}

function mapV6AssignMode(m?: Record<string, boolean>): V6AssignMode {
  return {
    '6plane': Boolean(m && m['6plane']),
    rfc4193: Boolean(m && m.rfc4193),
    zt: Boolean(m && m.zt),
  }
}

function mapNetwork(raw: ZTNetworkRaw): Network {
  const id = raw.nwid || raw.id || ''
  const dns =
    raw.dns && (raw.dns.domain || (raw.dns.servers && raw.dns.servers.length))
      ? { domain: raw.dns.domain || '', servers: raw.dns.servers || [] }
      : null
  return {
    id,
    name: raw.name ?? '',
    private: raw.private ?? true,
    v4AssignMode: mapV4Mode(raw.v4AssignMode),
    v6AssignMode: mapV6AssignMode(raw.v6AssignMode),
    ipPool: (raw.ipAssignmentPools || []).map((p, i) => ({
      id: `p${i}`,
      start: p.ipRangeStart || '',
      end: p.ipRangeEnd || '',
    })),
    routes: (raw.routes || []).map((rt, i) => ({
      id: `r${i}`,
      target: rt.target || '',
      via: rt.via || '',
    })),
    dns,
    mtu: typeof raw.mtu === 'number' && raw.mtu >= 1280 ? raw.mtu : 2800,
    enableBroadcast: raw.enableBroadcast ?? true,
    multicastLimit: typeof raw.multicastLimit === 'number' ? raw.multicastLimit : 32,
    relays: Array.isArray(raw.relays) ? raw.relays : [],
    authTokens:
      raw.authTokens && typeof raw.authTokens === 'object' ? raw.authTokens : null,
    rules: Array.isArray(raw.rules) ? raw.rules : [],
    capabilities: Array.isArray(raw.capabilities) ? raw.capabilities : [],
    tags: Array.isArray(raw.tags) ? raw.tags : [],
  }
}

function formatMemberVersion(raw: ZTMemberRaw): string {
  if (
    typeof raw.vMajor === 'number' &&
    raw.vMajor >= 0 &&
    typeof raw.vMinor === 'number' &&
    raw.vMinor >= 0 &&
    typeof raw.vRev === 'number' &&
    raw.vRev >= 0
  ) {
    return `${raw.vMajor}.${raw.vMinor}.${raw.vRev}`
  }
  return ''
}

function normalizeEpochMs(val?: number): number {
  if (typeof val !== 'number' || val <= 0) return 0
  // ZeroTier may return epoch seconds (< 1e11) or epoch ms
  return val < 1e11 ? val * 1000 : val
}

function mapMember(raw: ZTMemberRaw): Member {
  return {
    id: raw.address || raw.id || '',
    name: raw.name ?? '',
    authorized: raw.authorized ?? false,
    ipAssignments: Array.isArray(raw.ipAssignments) ? raw.ipAssignments : [],
    bridge: raw.activeBridge ?? false,
    autoAssign: !(raw.noAutoAssignIps ?? false),
    status: 'offline',
    lastSeen: normalizeEpochMs(raw.lastSeen),
    version: formatMemberVersion(raw),
    latency: null,
    preferredPath: '',
    activePathCount: 0,
    isBonded: false,
    authenticationExpiryTime: normalizeEpochMs(raw.authenticationExpiryTime),
    tags: Array.isArray(raw.tags)
      ? raw.tags.filter((t): t is [number, number] => Array.isArray(t) && t.length === 2)
      : [],
    capabilities: Array.isArray(raw.capabilities)
      ? raw.capabilities.filter((c): c is number => typeof c === 'number')
      : [],
    identity: typeof raw.identity === 'string' ? raw.identity : '',
    creationTime: normalizeEpochMs(raw.creationTime),
    lastAuthorizedTime: normalizeEpochMs(raw.lastAuthorizedTime),
    lastDeauthorizedTime: normalizeEpochMs(raw.lastDeauthorizedTime),
  }
}

export async function fetchNetworks(): Promise<Network[]> {
  try {
    const r = await apiFetch('/unstable/controller/network')
    const obj = (await r.json()) as { data?: ZTNetworkRaw[] }
    if (Array.isArray(obj?.data)) {
      return obj.data.map(mapNetwork)
    }
  } catch {
    /* fallback to standard /network + detail */
  }
  const idsResp = await apiFetch('/network')
  const ids: string[] = await idsResp.json()
  return Promise.all(
    ids.map(async (id) => {
      const r = await apiFetch(`/network/${encodeURIComponent(id)}`)
      return mapNetwork((await r.json()) as ZTNetworkRaw)
    }),
  )
}

export async function fetchMembers(nwid: string): Promise<Member[]> {
  try {
    const r = await apiFetch(`/unstable/controller/network/${encodeURIComponent(nwid)}/member`)
    const obj = (await r.json()) as { data?: ZTMemberRaw[] }
    if (Array.isArray(obj?.data)) {
      return obj.data.map(mapMember)
    }
  } catch {
    /* fallback to /member list + per-member detail */
  }
  const listResp = await apiFetch(`/network/${encodeURIComponent(nwid)}/member`)
  const list = (await listResp.json()) as Record<string, unknown>
  const ids = Object.keys(list)
  return Promise.all(
    ids.map(async (id) => {
      const r = await apiFetch(`/network/${encodeURIComponent(nwid)}/member/${encodeURIComponent(id)}`)
      return mapMember((await r.json()) as ZTMemberRaw)
    }),
  )
}

export async function fetchPeerList(): Promise<PeerDetail[]> {
  try {
    const r = await apiFetch('/peer')
    const arr = (await r.json()) as {
      address?: string
      version?: string
      role?: string
      latency?: number
      tunneled?: boolean
      isBonded?: boolean
      paths?: Partial<PeerPath>[]
    }[]
    if (!Array.isArray(arr)) return []
    const nowMs = Date.now()
    const nowSec = Math.floor(nowMs / 1000)
    return arr
      .filter((p): p is typeof p & { address: string } => typeof p.address === 'string' && p.address.length > 0)
      .map((p) => {
        const paths: PeerPath[] = (Array.isArray(p.paths) ? p.paths : []).map((x) => ({
          address: typeof x.address === 'string' ? x.address : '',
          active: Boolean(x.active),
          expired: Boolean(x.expired),
          preferred: Boolean(x.preferred),
          lastReceive: typeof x.lastReceive === 'number' ? x.lastReceive : 0,
          lastSend: typeof x.lastSend === 'number' ? x.lastSend : 0,
        }))
        let lastMs = 0
        let live = false
        let activePathCount = 0
        let preferredPath = ''
        for (const path of paths) {
          if (path.lastReceive > lastMs) lastMs = path.lastReceive
          if (path.active && !path.expired) {
            activePathCount += 1
            if (path.lastReceive + 10 * 60 * 1000 > nowMs) live = true
            if ((path.preferred || !preferredPath) && path.address) {
              preferredPath = path.address
            }
          }
        }
        const ls = Math.floor(lastMs / 1000)
        const tunneled = Boolean(p.tunneled)
        const status: PeerStatus =
          live && ls > 0 && nowSec - ls < 300 ? 'online' : tunneled ? 'relay' : 'offline'
        return {
          address: p.address,
          version: typeof p.version === 'string' ? p.version : '',
          role: typeof p.role === 'string' ? p.role.toUpperCase() : 'LEAF',
          latency: typeof p.latency === 'number' ? p.latency : -1,
          tunneled,
          isBonded: Boolean(p.isBonded),
          paths,
          status,
          lastSeen: ls,
          preferredPath,
          activePathCount,
        }
      })
  } catch {
    return []
  }
}

export function buildPeerMap(peers: PeerDetail[]): Record<string, PeerInfo> {
  const map: Record<string, PeerInfo> = {}
  for (const p of peers) {
    if (p.status === 'offline' && !p.tunneled) continue
    map[p.address] = {
      lastSeen: p.lastSeen,
      version: p.version || undefined,
      relay: p.status === 'relay',
      latency: p.latency >= 0 ? p.latency : null,
      preferredPath: p.preferredPath,
      activePathCount: p.activePathCount,
      isBonded: p.isBonded,
    }
  }
  return map
}

export async function fetchPeers(): Promise<Record<string, PeerInfo>> {
  const list = await fetchPeerList()
  return buildPeerMap(list)
}

export function withPeerStatus(
  members: Member[],
  peers: Record<string, PeerInfo>,
  controllerAddress = '',
): Member[] {
  const nowSec = Math.floor(Date.now() / 1000)
  return members.map((m) => {
    if (m.id && controllerAddress && m.id.toLowerCase() === controllerAddress.toLowerCase()) {
      return {
        ...m,
        status: 'online' as PeerStatus,
        lastSeen: Date.now(),
        latency: 0,
        preferredPath: 'local-loopback',
      }
    }
    const info = peers[m.id]
    if (!info) {
      return { ...m, status: 'offline' as PeerStatus, latency: null, preferredPath: '', activePathCount: 0 }
    }
    const ls = info.lastSeen || 0
    const status: PeerStatus =
      ls > 0 && nowSec - ls < 300 ? 'online' : info.relay ? 'relay' : 'offline'
    return {
      ...m,
      status,
      lastSeen: ls > 0 ? ls * 1000 : m.lastSeen,
      version: info.version || m.version || '',
      latency: status === 'offline' ? null : info.latency,
      preferredPath: info.preferredPath || '',
      activePathCount: info.activePathCount || 0,
      isBonded: info.isBonded || false,
    }
  })
}

export interface ControllerStatus {
  address: string
  apiVersion: number
  databaseReady: boolean
  nodeVersion?: string
  online?: boolean
  tcpFallbackActive?: boolean
}

export async function fetchControllerStatus(nets: Network[]): Promise<ControllerStatus> {
  let address = nets[0]?.id.slice(0, 10) || ''
  let nodeVersion: string | undefined
  let online: boolean | undefined
  let tcpFallbackActive: boolean | undefined
  try {
    const sr = await apiFetch('/status')
    const sraw = (await sr.json()) as {
      address?: string
      version?: string
      online?: boolean
      tcpFallbackActive?: boolean
    }
    if (sraw.address) address = sraw.address
    if (typeof sraw.version === 'string') nodeVersion = sraw.version
    if (typeof sraw.online === 'boolean') online = sraw.online
    if (typeof sraw.tcpFallbackActive === 'boolean') tcpFallbackActive = sraw.tcpFallbackActive
  } catch {
    /* fallback to first network prefix */
  }
  try {
    const r = await apiFetch('')
    const raw = (await r.json()) as { apiVersion?: number; databaseReady?: boolean }
    return {
      address,
      apiVersion: raw.apiVersion ?? 0,
      databaseReady: raw.databaseReady ?? false,
      nodeVersion,
      online,
      tcpFallbackActive,
    }
  } catch {
    return { address, apiVersion: 0, databaseReady: false, nodeVersion, online, tcpFallbackActive }
  }
}

export async function fetchNodeStatus(): Promise<NodeStatus> {
  const sr = await apiFetch('/status')
  const raw = (await sr.json()) as {
    address?: string
    online?: boolean
    version?: string
    tcpFallbackActive?: boolean
    planetWorldId?: number | string
    clock?: number
  }
  let health: Record<string, unknown> | null = null
  try {
    const hr = await fetch(`${API_BASE}/health`, { credentials: 'include' })
    if (hr.ok) {
      health = (await hr.json()) as Record<string, unknown>
    }
  } catch {
    health = null
  }
  return {
    address: raw.address || '',
    online: Boolean(raw.online),
    version: raw.version || '',
    tcpFallbackActive: Boolean(raw.tcpFallbackActive),
    planetWorldId: raw.planetWorldId ?? '—',
    clock: typeof raw.clock === 'number' ? raw.clock : 0,
    health,
  }
}

export async function fetchMoons(): Promise<MoonInfo[]> {
  const r = await apiFetch('/moon')
  const raw = (await r.json()) as MoonInfo[]
  return Array.isArray(raw) ? raw : []
}

export async function orbitMoon(worldId: string, seed?: string): Promise<void> {
  const wid = worldId.trim().toLowerCase()
  const s = (seed || wid).trim().toLowerCase()
  await apiFetch(`/moon/${encodeURIComponent(wid)}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ seed: s }),
  })
}

export async function deorbitMoon(worldId: string): Promise<void> {
  await apiFetch(`/moon/${encodeURIComponent(worldId.trim().toLowerCase())}`, {
    method: 'DELETE',
  })
}

export async function fetchHostNetworks(): Promise<HostNetwork[]> {
  const r = await apiFetch('/host/network')
  const arr = (await r.json()) as Partial<HostNetwork>[]
  if (!Array.isArray(arr)) return []
  return arr
    .filter((h): h is Partial<HostNetwork> & { id: string } => typeof h.id === 'string' && h.id.length > 0)
    .map((h) => ({
      id: h.id,
      name: h.name || '',
      status: h.status || 'UNKNOWN',
      type: h.type || 'PRIVATE',
      portDeviceName: h.portDeviceName || '—',
      assignedAddresses: Array.isArray(h.assignedAddresses) ? h.assignedAddresses : [],
      allowManaged: Boolean(h.allowManaged),
      allowGlobal: Boolean(h.allowGlobal),
      allowDefault: Boolean(h.allowDefault),
      allowDNS: Boolean(h.allowDNS),
      bridge: Boolean(h.bridge),
    }))
}

export async function joinHostNetwork(
  nwid: string,
  flags: Partial<Pick<HostNetwork, 'allowManaged' | 'allowGlobal' | 'allowDefault' | 'allowDNS'>>,
): Promise<void> {
  await apiFetch(`/host/network/${encodeURIComponent(nwid.trim().toLowerCase())}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(flags),
  })
}

export async function leaveHostNetwork(nwid: string): Promise<void> {
  await apiFetch(`/host/network/${encodeURIComponent(nwid.trim().toLowerCase())}`, {
    method: 'DELETE',
  })
}

export async function fetchBondShow(peer: string): Promise<Record<string, unknown>> {
  const r = await apiFetch(`/bond/show/${encodeURIComponent(peer.trim().toLowerCase())}`)
  return (await r.json()) as Record<string, unknown>
}

export async function rotateBond(peer: string): Promise<void> {
  await apiFetch(`/bond/rotate/${encodeURIComponent(peer.trim().toLowerCase())}`, {
    method: 'POST',
  })
}

function parsePrometheusMetrics(text: string): {
  scalars: Record<string, number>
  totals: Record<string, number>
} {
  const scalarNames = new Set([
    'controller_network_count',
    'controller_member_count',
    'controller_network_change_count',
    'controller_member_change_count',
    'controller_member_auth_count',
    'controller_member_deauth_count',
    'zt_num_networks',
  ])
  const groupedNames = new Set([
    'zt_packet',
    'zt_packet_error',
    'zt_data',
    'zt_network_packets',
  ])
  const scalars: Record<string, number> = {}
  const totals: Record<string, number> = {}

  for (const rawLine of text.split('\n')) {
    const line = rawLine.trim()
    if (!line || line.startsWith('#')) continue
    const idxBrace = line.indexOf('{')
    const idxSpace = line.search(/\s/)
    const nameEnd =
      idxBrace >= 0 && (idxSpace < 0 || idxBrace < idxSpace)
        ? idxBrace
        : idxSpace >= 0
          ? idxSpace
          : line.length
    const name = line.slice(0, nameEnd)
    const closeBrace = line.lastIndexOf('}')
    const valStr = (closeBrace >= 0 ? line.slice(closeBrace + 1) : line.slice(nameEnd))
      .trim()
      .split(/\s+/)[0]
    const val = Number(valStr)
    if (!Number.isFinite(val)) continue
    if (scalarNames.has(name)) {
      scalars[name] = val
    }
    if (groupedNames.has(name)) {
      totals[name] = (totals[name] || 0) + val
    }
  }
  return { scalars, totals }
}

export async function fetchMetrics(): Promise<MetricsResult> {
  const r = await fetch(`${API_BASE}/metrics`, { credentials: 'include' })
  if (r.status === 404 || r.status === 405) {
    return {
      available: false,
      status: r.status,
      note: 'ZeroTier /metrics 当前未启用（1.16.1+ 可在宿主机 local.conf 中设置 {"settings":{"enableMetrics":true}} 后重启 zerotier-one）。',
      scalars: {},
      totals: {},
    }
  }
  if (!r.ok) {
    throw new Error((await r.text().catch(() => '')) || `HTTP ${r.status}`)
  }
  const text = await r.text()
  if (!text.trim()) {
    return {
      available: false,
      status: r.status,
      note: 'ZeroTier /metrics 返回为空，请检查 local.conf 中是否已启用 enableMetrics。',
      scalars: {},
      totals: {},
    }
  }
  const parsed = parsePrometheusMetrics(text)
  return {
    available: true,
    scalars: parsed.scalars,
    totals: parsed.totals,
    raw: text.length > 65536 ? `${text.slice(0, 65536)}\n...(已截断)` : text,
  }
}

// ---- 写入：均透传后端代理到控制器 ----
export interface MemberPatch {
  authorized?: boolean
  name?: string
  ipAssignments?: string[]
  bridge?: boolean
  autoAssign?: boolean
  authenticationExpiryTime?: number
  tags?: [number, number][]
  capabilities?: number[]
}

export async function saveMember(nwid: string, id: string, patch: MemberPatch): Promise<void> {
  const body: Record<string, unknown> = {}
  if (patch.authorized !== undefined) body.authorized = patch.authorized
  if (patch.name !== undefined) body.name = patch.name
  if (patch.ipAssignments !== undefined) body.ipAssignments = patch.ipAssignments
  if (patch.bridge !== undefined) body.activeBridge = patch.bridge
  if (patch.autoAssign !== undefined) body.noAutoAssignIps = !patch.autoAssign
  if (patch.authenticationExpiryTime !== undefined) {
    body.authenticationExpiryTime = patch.authenticationExpiryTime
  }
  if (patch.tags !== undefined) body.tags = patch.tags
  if (patch.capabilities !== undefined) body.capabilities = patch.capabilities
  await apiFetch(`/network/${encodeURIComponent(nwid)}/member/${encodeURIComponent(id)}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
}

export async function batchSaveMembers(
  nwid: string,
  ids: string[],
  patch: MemberPatch,
): Promise<{ succeeded: string[]; failed: string[] }> {
  const results = await Promise.allSettled(ids.map((id) => saveMember(nwid, id, patch)))
  const succeeded: string[] = []
  const failed: string[] = []
  results.forEach((res, idx) => {
    if (res.status === 'fulfilled') succeeded.push(ids[idx])
    else failed.push(ids[idx])
  })
  return { succeeded, failed }
}

export async function batchDeleteMembers(
  nwid: string,
  ids: string[],
): Promise<{ succeeded: string[]; failed: string[] }> {
  const results = await Promise.allSettled(ids.map((id) => deleteMemberApi(nwid, id)))
  const succeeded: string[] = []
  const failed: string[] = []
  results.forEach((res, idx) => {
    if (res.status === 'fulfilled') succeeded.push(ids[idx])
    else failed.push(ids[idx])
  })
  return { succeeded, failed }
}

export async function saveNetwork(
  nwid: string,
  net: Network,
  opts?: { includeRules?: boolean },
): Promise<void> {
  const body: Record<string, unknown> = {
    name: net.name,
    private: net.private,
    ipAssignmentPools: net.ipPool.map((r) => ({ ipRangeStart: r.start, ipRangeEnd: r.end })),
    routes: net.routes.map((rt) => ({ target: rt.target, via: rt.via || null })),
    // ZeroTier EmbeddedNetworkController ignores dns: null; empty object clears DNS.
    dns: net.dns
      ? { domain: net.dns.domain, servers: net.dns.servers }
      : { domain: '', servers: [] },
    v4AssignMode: { zt: net.v4AssignMode === 'zt' },
    v6AssignMode: {
      '6plane': Boolean(net.v6AssignMode['6plane']),
      rfc4193: Boolean(net.v6AssignMode.rfc4193),
      zt: Boolean(net.v6AssignMode.zt),
    },
    mtu: net.mtu,
    enableBroadcast: net.enableBroadcast,
    multicastLimit: net.multicastLimit,
    relays: net.relays,
  }
  if (net.authTokens !== null) {
    body.authTokens = net.authTokens
  }
  if (opts?.includeRules) {
    body.rules = net.rules
    body.capabilities = net.capabilities
    body.tags = net.tags
  }
  await apiFetch(`/network/${encodeURIComponent(nwid)}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
}

export async function createNetworkApi(net: Network): Promise<string> {
  const r = await apiFetch('/network', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: '{}',
  })
  const raw = (await r.json()) as { nwid?: string; id?: string }
  const nwid = raw.nwid || raw.id || ''
  if (nwid) await saveNetwork(nwid, net)
  return nwid
}

export async function deleteNetworkApi(nwid: string): Promise<void> {
  await apiFetch(`/network/${encodeURIComponent(nwid)}`, { method: 'DELETE' })
}

export async function deleteMemberApi(nwid: string, id: string): Promise<void> {
  await apiFetch(`/network/${encodeURIComponent(nwid)}/member/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  })
}

export async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text)
      return true
    }
  } catch {
    /* fall through to legacy path */
  }
  try {
    const ta = document.createElement('textarea')
    ta.value = text
    ta.style.position = 'fixed'
    ta.style.opacity = '0'
    ta.style.pointerEvents = 'none'
    document.body.appendChild(ta)
    ta.focus()
    ta.select()
    const ok = document.execCommand('copy')
    document.body.removeChild(ta)
    return ok
  } catch {
    return false
  }
}
