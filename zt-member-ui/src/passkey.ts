// ============================================================================
// WebAuthn / Passkey 客户端封装（原生浏览器 API + Signal API 渐进增强）
// 依赖 main.tsx 顶部导入的 `webauthn-polyfills` 补齐较旧浏览器上的
// `parseCreationOptionsFromJSON` / `parseRequestOptionsFromJSON` / `toJSON` / `getClientCapabilities`。
// ============================================================================

export interface AuthStatus {
  initialized: boolean
  rpId: string
  rpName: string
  origin: string
  basePath?: string
  accessUrl?: string
}

export interface AuthUser {
  id: string
  name: string
  displayName: string
  rpId: string
  passkeyName: string
  credentialId?: string
}

export interface PasskeyItem {
  id: string
  name: string
  aaguid: string
  alg: number
  deviceType: 'singleDevice' | 'multiDevice' | string
  backedUp: boolean
  transports: string[]
  registeredAt: number
  lastUsedAt: number | null
}

export interface PasskeyListResponse {
  rpId: string
  userId: string
  credentials: PasskeyItem[]
}

export interface PasskeyCapabilities {
  secureContext: boolean
  supported: boolean
  platformAvailable: boolean
  conditionalGet: boolean
}

export interface PasskeyActionResult {
  ok: boolean
  cancelled?: boolean
  error?: string
  user?: AuthUser
  credential?: PasskeyItem
}

interface ModernPublicKeyCredentialConstructor {
  getClientCapabilities?: () => Promise<Record<string, boolean | undefined>>
  parseCreationOptionsFromJSON?: (options: unknown) => PublicKeyCredentialCreationOptions
  parseRequestOptionsFromJSON?: (options: unknown) => PublicKeyCredentialRequestOptions
  signalUnknownCredential?: (options: { rpId: string; credentialId: string }) => Promise<void>
  signalAllAcceptedCredentials?: (options: {
    rpId: string
    userId: string
    allAcceptedCredentialIds: string[]
  }) => Promise<void>
  signalCurrentUserDetails?: (options: {
    rpId: string
    userId: string
    name: string
    displayName: string
  }) => Promise<void>
}

type ModernPublicKeyCredential = Omit<PublicKeyCredential, 'toJSON'> & {
  toJSON?: () => Record<string, unknown> & { id?: string; response?: Record<string, unknown> }
}

function getPKC(): ModernPublicKeyCredentialConstructor | undefined {
  if (typeof window === 'undefined' || !('PublicKeyCredential' in window)) {
    return undefined
  }
  return window.PublicKeyCredential as unknown as ModernPublicKeyCredentialConstructor
}

/** 严格校验 unpadded Base64URL（Signal API 原生校验规则）。 */
export function isValidBase64Url(value: string): boolean {
  return (
    typeof value === 'string' &&
    value.length > 0 &&
    value.length % 4 !== 1 &&
    /^[A-Za-z0-9_-]+$/.test(value)
  )
}

export async function detectPasskeyCapabilities(): Promise<PasskeyCapabilities> {
  const secureContext = typeof window !== 'undefined' && Boolean(window.isSecureContext)
  const PKC = getPKC()
  if (!secureContext || !PKC) {
    return {
      secureContext,
      supported: false,
      platformAvailable: false,
      conditionalGet: false,
    }
  }
  if (typeof PKC.getClientCapabilities !== 'function') {
    return {
      secureContext: true,
      supported: true,
      platformAvailable: false,
      conditionalGet: false,
    }
  }
  try {
    const caps = await PKC.getClientCapabilities()
    return {
      secureContext: true,
      supported: true,
      platformAvailable: Boolean(caps.passkeyPlatformAuthenticator),
      conditionalGet: Boolean(caps.conditionalGet),
    }
  } catch {
    return {
      secureContext: true,
      supported: true,
      platformAvailable: false,
      conditionalGet: false,
    }
  }
}

export async function signalUnknownCredential(rpId: string, credentialId: string): Promise<void> {
  const PKC = getPKC()
  if (!PKC?.signalUnknownCredential) return
  if (!rpId || !isValidBase64Url(credentialId)) {
    console.warn('signalUnknownCredential skipped: invalid rpId or credentialId')
    return
  }
  try {
    await PKC.signalUnknownCredential({ rpId, credentialId })
  } catch (e) {
    console.warn('signalUnknownCredential warning:', e)
  }
}

export async function signalAllAcceptedCredentials(
  rpId: string,
  userId: string,
  credentialIds: string[],
): Promise<void> {
  const PKC = getPKC()
  if (!PKC?.signalAllAcceptedCredentials) return
  if (!rpId || !isValidBase64Url(userId) || !credentialIds.every(isValidBase64Url)) {
    console.warn('signalAllAcceptedCredentials skipped: invalid rpId, userId, or credential IDs')
    return
  }
  try {
    await PKC.signalAllAcceptedCredentials({
      rpId,
      userId,
      allAcceptedCredentialIds: credentialIds,
    })
  } catch (e) {
    console.warn('signalAllAcceptedCredentials warning:', e)
  }
}

export async function signalCurrentUserDetails(
  rpId: string,
  userId: string,
  name: string,
  displayName: string,
): Promise<void> {
  const PKC = getPKC()
  if (!PKC?.signalCurrentUserDetails) return
  if (!rpId || !isValidBase64Url(userId)) {
    console.warn('signalCurrentUserDetails skipped: invalid rpId or userId')
    return
  }
  try {
    await PKC.signalCurrentUserDetails({ rpId, userId, name, displayName })
  } catch (e) {
    console.warn('signalCurrentUserDetails warning:', e)
  }
}

async function readErrorMessage(res: Response, fallback: string): Promise<string> {
  try {
    const data = (await res.json()) as { error?: string }
    if (data?.error) return data.error
  } catch {
    /* ignore */
  }
  return fallback
}

function webAuthnErrorMessage(err: unknown): { cancelled: boolean; message: string } {
  const name = err instanceof DOMException || err instanceof Error ? err.name : ''
  if (name === 'NotAllowedError') {
    return { cancelled: true, message: '已取消或超时，请重试' }
  }
  if (name === 'AbortError') {
    return { cancelled: true, message: '操作已中断' }
  }
  if (name === 'InvalidStateError') {
    return { cancelled: false, message: '当前设备已存在该账户的通行密钥' }
  }
  if (name === 'SecurityError') {
    return {
      cancelled: false,
      message: '当前访问地址或 HTTPS 证书与后端配置的 RP ID 不匹配',
    }
  }
  return { cancelled: false, message: err instanceof Error ? err.message : '通行密钥操作失败' }
}

function getAuthenticatorTransports(cred: Pick<PublicKeyCredential, 'response'>): string[] {
  const resp = cred.response as AuthenticatorAttestationResponse & {
    getTransports?: () => string[]
  }
  if (typeof resp.getTransports === 'function') {
    try {
      const list = resp.getTransports()
      if (Array.isArray(list)) return list.filter((x) => typeof x === 'string')
    } catch {
      /* ignore */
    }
  }
  return []
}

export async function fetchAuthStatus(): Promise<AuthStatus> {
  const r = await fetch('api/auth/status', { credentials: 'include' })
  if (!r.ok) {
    throw new Error(await readErrorMessage(r, '无法获取认证状态'))
  }
  return (await r.json()) as AuthStatus
}

export async function registerPasskey(params: {
  setupToken?: string
  name?: string
}): Promise<PasskeyActionResult> {
  const PKC = getPKC()
  if (!window.isSecureContext || !PKC) {
    return { ok: false, error: '当前环境不支持 Passkey，请通过 HTTPS 域名访问' }
  }
  if (typeof PKC.parseCreationOptionsFromJSON !== 'function') {
    return { ok: false, error: '浏览器缺少 WebAuthn JSON 解析支持，请升级浏览器' }
  }

  let optionsJson: Record<string, unknown>
  try {
    const optRes = await fetch('api/auth/passkey/register/options', {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(params.setupToken ? { setupToken: params.setupToken } : {}),
    })
    if (!optRes.ok) {
      return { ok: false, error: await readErrorMessage(optRes, '获取注册参数失败') }
    }
    optionsJson = (await optRes.json()) as Record<string, unknown>
  } catch (e) {
    return { ok: false, error: e instanceof Error ? e.message : '网络请求失败' }
  }

  let publicKey: PublicKeyCredentialCreationOptions
  try {
    publicKey = PKC.parseCreationOptionsFromJSON(optionsJson)
  } catch (e) {
    return { ok: false, error: e instanceof Error ? e.message : '解析注册参数失败' }
  }

  const serverRpId =
    publicKey.rp?.id ||
    (typeof (optionsJson.rp as { id?: unknown } | undefined)?.id === 'string'
      ? ((optionsJson.rp as { id: string }).id)
      : '')

  let credential: ModernPublicKeyCredential | null
  try {
    credential = (await navigator.credentials.create({
      publicKey,
    })) as ModernPublicKeyCredential | null
  } catch (err) {
    const info = webAuthnErrorMessage(err)
    return { ok: false, cancelled: info.cancelled, error: info.message }
  }

  if (!credential) {
    return { ok: false, cancelled: true, error: '未创建通行密钥' }
  }
  if (typeof credential.toJSON !== 'function') {
    return { ok: false, error: '浏览器不支持序列化通行密钥响应' }
  }

  const encoded = credential.toJSON()
  const encodedResp = (encoded.response ?? {}) as Record<string, unknown>
  const transports = Array.isArray(encodedResp.transports)
    ? encodedResp.transports
    : getAuthenticatorTransports(credential)
  const payload = {
    ...encoded,
    response: {
      ...encodedResp,
      transports,
    },
    ...(params.name?.trim() ? { name: params.name.trim() } : {}),
  }
  const encodedId = typeof encoded.id === 'string' ? encoded.id : ''

  try {
    const verifyRes = await fetch('api/auth/passkey/register/verify', {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    })
    if (!verifyRes.ok) {
      if (serverRpId && encodedId) {
        await signalUnknownCredential(serverRpId, encodedId)
      }
      return { ok: false, error: await readErrorMessage(verifyRes, '通行密钥验证失败') }
    }
    const data = (await verifyRes.json()) as {
      ok: boolean
      credential?: PasskeyItem
      user?: AuthUser
    }
    return { ok: true, credential: data.credential, user: data.user }
  } catch (err) {
    if (serverRpId && encodedId) {
      await signalUnknownCredential(serverRpId, encodedId)
    }
    return { ok: false, error: err instanceof Error ? err.message : '服务器校验请求失败' }
  }
}

export async function loginWithPasskey(): Promise<PasskeyActionResult> {
  const PKC = getPKC()
  if (!window.isSecureContext || !PKC) {
    return { ok: false, error: '当前环境不支持 Passkey，请通过 HTTPS 域名访问' }
  }
  if (typeof PKC.parseRequestOptionsFromJSON !== 'function') {
    return { ok: false, error: '浏览器缺少 WebAuthn JSON 解析支持，请升级浏览器' }
  }

  let optionsJson: Record<string, unknown>
  try {
    const optRes = await fetch('api/auth/passkey/login/options', {
      method: 'POST',
      credentials: 'include',
    })
    if (!optRes.ok) {
      return { ok: false, error: await readErrorMessage(optRes, '获取登录挑战失败') }
    }
    optionsJson = (await optRes.json()) as Record<string, unknown>
  } catch (e) {
    return { ok: false, error: e instanceof Error ? e.message : '网络请求失败' }
  }

  let publicKey: PublicKeyCredentialRequestOptions
  try {
    publicKey = PKC.parseRequestOptionsFromJSON(optionsJson)
  } catch (e) {
    return { ok: false, error: e instanceof Error ? e.message : '解析登录参数失败' }
  }

  const serverRpId =
    publicKey.rpId || (typeof optionsJson.rpId === 'string' ? optionsJson.rpId : '')

  let credential: ModernPublicKeyCredential | null
  try {
    credential = (await navigator.credentials.get({
      publicKey,
    })) as ModernPublicKeyCredential | null
  } catch (err) {
    const info = webAuthnErrorMessage(err)
    return { ok: false, cancelled: info.cancelled, error: info.message }
  }

  if (!credential) {
    return { ok: false, cancelled: true, error: '未选择通行密钥' }
  }
  if (typeof credential.toJSON !== 'function') {
    return { ok: false, error: '浏览器不支持序列化通行密钥响应' }
  }

  const encoded = credential.toJSON()
  const encodedId = typeof encoded.id === 'string' ? encoded.id : ''

  try {
    const verifyRes = await fetch('api/auth/passkey/login/verify', {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(encoded),
    })
    if (!verifyRes.ok) {
      if (verifyRes.status === 404 && serverRpId && encodedId) {
        await signalUnknownCredential(serverRpId, encodedId)
      }
      return {
        ok: false,
        error:
          verifyRes.status === 404
            ? '该通行密钥未注册或已被移除'
            : await readErrorMessage(verifyRes, '通行密钥验证失败'),
      }
    }
    const data = (await verifyRes.json()) as { ok: boolean; user?: AuthUser }
    return { ok: true, user: data.user }
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : '服务器校验请求失败' }
  }
}

export async function fetchPasskeys(): Promise<PasskeyListResponse> {
  const r = await fetch('api/auth/passkeys', { credentials: 'include' })
  if (!r.ok) {
    throw new Error(await readErrorMessage(r, '获取通行密钥列表失败'))
  }
  return (await r.json()) as PasskeyListResponse
}

export async function renamePasskey(id: string, name: string): Promise<PasskeyItem> {
  const r = await fetch(`api/auth/passkeys/${encodeURIComponent(id)}`, {
    method: 'PUT',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ name }),
  })
  if (!r.ok) {
    throw new Error(await readErrorMessage(r, '重命名失败'))
  }
  return (await r.json()) as PasskeyItem
}

export async function deletePasskey(id: string): Promise<void> {
  const r = await fetch(`api/auth/passkeys/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    credentials: 'include',
  })
  if (!r.ok) {
    throw new Error(await readErrorMessage(r, '删除失败'))
  }
}

export async function updateAdminUser(
  name: string,
  displayName: string,
): Promise<{ id: string; userId: string; name: string; displayName: string; rpId: string }> {
  const r = await fetch('api/auth/user', {
    method: 'PUT',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ name, displayName }),
  })
  if (!r.ok) {
    throw new Error(await readErrorMessage(r, '更新管理员信息失败'))
  }
  return (await r.json()) as {
    id: string
    userId: string
    name: string
    displayName: string
    rpId: string
  }
}

export type ProviderIconType = 'apple' | 'google' | 'windows' | 'vault' | 'key' | 'generic'

export interface AaguidInfo {
  label: string
  iconType: ProviderIconType
}

const AAGUID_MAP: Record<string, AaguidInfo> = {
  'fbfc3007-154e-4ecc-8c0b-6e020557d7bd': { label: 'iCloud 钥匙串', iconType: 'apple' },
  'dd4ec289-e01d-41c9-bb89-70fa845d4bf2': { label: 'iCloud 钥匙串', iconType: 'apple' },
  'ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4': { label: 'Google 密码管理器', iconType: 'google' },
  'adce0002-35bc-c60a-648b-0b25f1f05503': { label: 'Chrome (macOS)', iconType: 'google' },
  '08987058-cadc-4b81-b6e1-30de50dcbe96': { label: 'Windows Hello', iconType: 'windows' },
  '9ddd1817-af5a-4672-a2b9-3e3dd95000a9': { label: 'Windows Hello', iconType: 'windows' },
  '6028b017-b1d4-4c02-b4b3-afcdafc96bb2': { label: 'Windows Hello', iconType: 'windows' },
  'bada5566-a7aa-401f-bd96-45619a55120d': { label: '1Password', iconType: 'vault' },
  'd548826e-79b4-db40-a3d8-11116f7e8349': { label: 'Bitwarden', iconType: 'vault' },
  'de503f9c-21a4-4f76-b4b7-558eb55c6f89': { label: 'KeePassXC', iconType: 'vault' },
  '2fc0579f-8113-47ea-b116-bb5a8db9202a': { label: 'YubiKey', iconType: 'key' },
  'cb69481e-8ff7-4039-93ec-0a2729a154a8': { label: 'YubiKey', iconType: 'key' },
  'fa2b99dc-9e39-4257-8f92-4a30d23c4118': { label: 'YubiKey', iconType: 'key' },
  'ee882879-721c-4913-9775-3dfcce97072a': { label: 'YubiKey', iconType: 'key' },
  '73bb0cd4-e502-49b8-9c6f-b59445bf720b': { label: 'YubiKey', iconType: 'key' },
  'c5ef55ff-ad9a-4b9f-b580-adebafe026d0': { label: 'YubiKey', iconType: 'key' },
  '149a2021-8ef6-4133-96b8-81f8d5b7f1f5': { label: 'YubiKey', iconType: 'key' },
}

export function lookupAaguid(aaguid?: string): AaguidInfo {
  if (!aaguid || aaguid === '00000000-0000-0000-0000-000000000000') {
    return { label: '未知提供商', iconType: 'generic' }
  }
  return AAGUID_MAP[aaguid.toLowerCase()] ?? { label: '通用通行密钥', iconType: 'generic' }
}
