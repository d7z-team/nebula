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
  RenewalURL: string
  SyncCRL: boolean
  KeyState: 'ready' | 'locked' | 'external'
  DefaultStaticPeers?: string[]
  Deployments: string[] | null
  From: string
  ID: string
  Parent: string
  Network: string
  Number: string
  NextUpdate: string
  URL: string
  Via: string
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
export interface Deployment {
  Forwards: { MeshToHost: Forward[] | null; HostToMesh: Forward[] | null }
  StaticPeers: string[] | null
  Routes: { Advertise: string[] | null; Accept: { prefix: string; via?: string }[] | null }
  AnycastIPs: string[] | null
  Interface: { Mode: string; Name: string; MTU: number; RouteTable: number }
  Relay: boolean
  Management: boolean
  MaxCircuits: number
  CircuitsPerNeighbor: number
  BytesPerSecond: number
  Broadcast: boolean
  Multicast: { Enabled: boolean; Groups: string[] | null }
}
export interface MemberSummary {
  AdvertisedRoutes?: string[]
  Name: string
  Peer: string
  Issuer: string
  Addresses: Addresses
  Identity: Credential
  Grant: Credential | null
}
export interface RenewalPermission {
  Enabled: boolean
  Until?: string | null
}
export interface MemberDetails {
  IdentityRenewal: RenewalPermission
  GrantRenewal: RenewalPermission
  CRLs: { ID: string; OnPath: boolean; URL: string; Via: string }[] | null
  HasCSR: boolean
  Identities: Leaf[]
  Grants: Leaf[] | null
  Routes: string[] | null
  VIPs: string[] | null
  ExportIssue: string
  Settings: Deployment
  ExtraIssuers: string[] | null
}
export type Member = MemberSummary & MemberDetails
export interface Inventory {
  Issuers: Issuer[]
  Members: MemberSummary[]
  Pending: Decision[]
}
export interface IssuerInput {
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
  Name?: string
  Issuer?: string
  Settings?: Deployment
  not_after?: string
  IPv4?: string
  IPv6?: string
  ExtraIssuers?: string[]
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

export async function send(path: string, data?: unknown, method = data === undefined ? 'GET' : 'POST') {
  const headers = new Headers()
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
    if (response.status !== 423) return response
    const { Issuer } = await response.json()
    await unlockIssuer(Issuer)
  }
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
