import { shallowRef } from 'vue'

export interface Credential {
  HistoryKeys?: string[]
  SignedName: string
  Actions: string[] | null
  RevokedBy: string
  RevokedSerial: string
  RevokedCRL: string
  Role: string
  Name: string
  State: string
  Issue: string
  Subject: string
  Serial: string
  Fingerprint: string
  Expires: string
  Archived: boolean
  CanIssue: boolean
}
export interface Issuer extends Credential {
  ExtendedKeyUsage: string[] | null
  Limits?: { Expires: string; RemainingCADepth: number }
  CRLBytes: number
  CRLEntries: number
  ServiceURLs: string[] | null
  ExternalServices: string[] | null
  DistributionPoints: string[] | null
  KeyState: 'ready' | 'locked' | 'external'
  DefaultStaticPeers?: string[]
  Deployments: Target[] | null
  From: string
  ID: string
  Parent: string
  Cluster: string
  Network: string
  Number: string
  NextUpdate: string
  Routes: string[] | null
  Pools: string[] | null
  Prefixes: string[] | null
}
interface Addresses {
  ipv4: string
  ipv6: string
}
export interface Leaf {
  Fingerprint: string
  RevokedAt: string | null
  CRL: string
  Issuer: string
  Serial: string
  From: string
  Until: string
}
export interface Forward {
  Protocol: string
  Listen: string
  Target: string
}
export type PathMode = 'auto' | 'direct-only' | 'relay-only'
export interface Deployment {
  Forwards: { MeshToHost: Forward[] | null; HostToMesh: Forward[] | null }
  StaticPeers: string[] | null
  Routes: { Advertise: string[] | null; Accept: { prefix: string; via?: string }[] | null }
  AnycastIPs: string[] | null
  Interface: { Mode: string; Name: string; MTU: number; RouteTable: number }
  Relay: boolean
  PathPolicy: { Default: '' | 'auto' | 'direct-only'; Peers: Record<string, PathMode> | null }
  Management: boolean
  MaxCircuits: number
  CircuitsPerNeighbor: number
  BytesPerSecond: number
  Broadcast: boolean
  Multicast: { Enabled: boolean; Groups: string[] | null }
}
export interface Membership {
  Cluster: string
  Issuer: string
  Grant: Credential
  Addresses: Addresses
  AdvertisedRoutes?: string[]
}
export interface MemberSummary {
  IdentityIssuer: string
  Peer: string
  Identity: Credential
  Memberships: Membership[] | null
}
export interface RenewalPermission {
  Enabled: boolean
  Until?: string | null
}
export interface MemberDetails {
  IdentityRenewal: RenewalPermission
  GrantRenewal: RenewalPermission
  CRLDistributionPoints: { Issuer: string; URL: string }[] | null
  HasCSR: boolean
  Identities: Leaf[]
  Grants: Leaf[] | null
  Routes: string[] | null
  VIPs: string[] | null
  ExportIssue: string
  Settings: Deployment
}
export type Member = MemberSummary &
  MemberDetails & {
    Name: string
    Issuer: string
    Grant?: Credential
    Addresses?: Addresses
  }
export interface Inventory {
  AllowUnknownRevocation: boolean
  ServiceURLs: string[] | null
  Issuers: Issuer[]
  Members: MemberSummary[]
  Pending: Decision[]
}
export interface IssuerInput {
  IdentityCA?: boolean
  MaxPathLen?: number
  DistributionPoints?: string[]
  ID: string
  Parent: string
  not_after?: string
  Network?: string
  Prefixes?: string[]
  Routes?: string[]
  Pools?: string[]
  Certificate?: string
  Key?: string
  Password?: string
  CRL?: string
  Fingerprint?: string
  FirstCRL?: boolean
}
export interface MemberInput {
  IdentityIssuer?: string
  IdentityRenewal?: RenewalPermission
  GrantRenewal?: RenewalPermission
  Name?: string
  Issuer?: string
  Settings?: Deployment
  not_after?: string
  IPv4?: string
  IPv6?: string
  CSR?: string
  Fingerprint?: string
  NodePEM?: string
  GrantPEM?: string
  IdentityOnly?: boolean
  Generate?: boolean
  Routes?: string[]
  VIPs?: string[]
}
export interface Certificate {
  ExtendedKeyUsage?: string[] | null
  MaxPathLen?: number
  Subject: string
  Issuer: string
  Fingerprint: string
  Serial: string
  From: string
  Until: string
  Addresses?: string[]
  Prefixes?: string[]
  Scope?: {
    Network: string
    RoutedPrefixes: string[] | null
    AnycastPools: string[] | null
    AnycastIPs: string[] | null
  }
}
export const unlockPrompt = shallowRef<({ issuer: string } & PromiseWithResolvers<void>) | null>(null)

export function unlockIssuer(issuer: string) {
  const prompt = (unlockPrompt.value ??= { issuer, ...Promise.withResolvers<void>() })
  return prompt.promise
}

export const adminToken = shallowRef('')

export async function send(path: string, data?: unknown, method = data === undefined ? 'GET' : 'POST') {
  const token = adminToken.value
  const headers = new Headers({ Authorization: 'Bearer ' + token })
  let body: BodyInit | undefined
  if (data instanceof Uint8Array) {
    headers.set('Content-Type', 'application/octet-stream')
    body = new Blob([new Uint8Array(data)])
  } else if (data !== undefined) {
    headers.set('Content-Type', 'application/json')
    body = JSON.stringify(data)
  }
  for (;;) {
    const response = await fetch('/api/' + path, { method, headers, body })
    if (token !== adminToken.value) throw new Error('管理员会话已变更。')
    if (response.status === 401) {
      adminToken.value = ''
      const error = new Error('请输入当前工作目录的管理员令牌。')
      unlockPrompt.value?.reject(error)
      unlockPrompt.value = null
      throw error
    }
    if (response.status !== 423) return response
    const { Issuer } = await response.json()
    await unlockIssuer(Issuer)
  }
}
const operationMessages = new Map([
  [
    'identity CA requires only clientAuth and serverAuth usages and no network scope',
    '身份 CA 须仅包含 clientAuth 和 serverAuth，且无网络范围。'
  ],
  ['grant CA requires only the codeSigning extended key usage', '集群和站点 CA 须仅包含 codeSigning 用途。'],
  ['CRL exceeds the 16 MiB DER limit', '吊销清单超过 16 MiB，本次变更未生效。请轮换签发者。'],
  ['expected one PEM CSR', '请上传一份 PEM 格式的签发申请文件（CSR）。'],
  ['supply the member CSR and approved SPKI fingerprint', '请上传签发申请文件，并填写已核对的公钥指纹。'],
  ['CSR fingerprint mismatch', '公钥指纹与签发申请不匹配。请向申请方重新核对。'],
  ['CSR must match the registered identity', '申请文件中的公钥与已登记的节点身份不匹配。'],
  ['confirm the trusted root certificate SHA-256 fingerprint', '根证书指纹不匹配。请从可信来源重新核对。'],
  ['expected one PKCS#8 CA private key', '请选择 PKCS#8 PEM 格式的 CA 私钥。'],
  ['issuer key mismatch', '导入的私钥与 CA 证书不匹配。'],
  ['certificate role does not match the issuer hierarchy', '证书用途与所选的身份、集群或站点层级不符。'],
  ['issuer has no free member address in this family', '当前签发者的网段中已无可用地址。'],
  ['issuer belongs to another cluster', '请选择目标集群内的签发者。'],
  ['node identity is archived', '节点身份已归档。'],
  ['cluster grant is archived', '此集群授权已归档。'],
  ['another withdrawal is pending', '已有相关吊销操作在等待处理。'],
  ['node identity withdrawal is pending', '节点身份正在等待吊销。'],
  ['cluster grant withdrawal is pending', '此集群授权正在等待吊销。']
])

export function operationError(error: unknown) {
  const detail = (error instanceof Error ? error.message : String(error)).trim()
  const translated = operationMessages.get(detail)
  if (translated) return translated
  const missingPoint = /^(.+): missing HTTPS CRL distribution point$/.exec(detail)
  if (missingPoint) return missingPoint[1] + ' 缺少 HTTPS 吊销分发点，请补签证书。'
  const missingRecovery = /^(.+): missing HTTPS renewal recovery service$/.exec(detail)
  if (missingRecovery) return missingRecovery[1] + ' 缺少 HTTPS 续约恢复入口，请设置证书服务地址。'
  const expired = /^refresh the expired (.+) CRL$/.exec(detail)
  if (expired) return expired[1] + ' 的吊销清单已过期，请更新后重试。'
  const address = /^unavailable member address (.+)$/.exec(detail)
  if (address) return '地址 ' + address[1] + ' 不可用。请检查是否在授权网段内，或已被其他节点占用。'
  return detail
}

export async function request(path: string, data?: unknown, method?: string) {
  const response = await send(path, data, method)
  if (!response.ok) throw new Error((await response.text()).trim() || response.statusText)
  return response
}
export async function json<T>(path: string, data?: unknown): Promise<T> {
  return (await request(path, data)).json()
}

export interface Target {
  Kind: string
  ID: string
  Cluster?: string
}
export interface Decision {
  Signed: Record<string, string>
  Target: Target
  Token: string
  Completed: boolean
  Affected: Target[]
  Versions: Record<string, string[]>
  External: Record<string, string[]>
  RemovedRoutes: string[] | null
  RemovedVIPs: string[] | null
  RemovedForwards: Forward[] | null
}
