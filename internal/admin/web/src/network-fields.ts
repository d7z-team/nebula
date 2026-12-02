import ipaddr from 'ipaddr.js'

export function certificateURLIssue(raw: string, distributionPoint = false) {
  const value = raw.trim()
  if (!value) return ''
  if (!/^https?:\/\/[^/?#@\\\s]+(?:[/?][^#]*)?$/.test(value) || !URL.canParse(value))
    return '请填写完整的证书服务地址。'
  const url = new URL(value)
  if (!distributionPoint && url.search) return '服务基址不能包含查询参数。'
  if (url.protocol === 'http:') {
    const parsed = socketIP(url.hostname.replace(/^\[|\]$/g, ''), false)
    if (!parsed || ['loopback', 'linkLocal', 'multicast', 'unspecified', 'broadcast'].includes(parsed.ip.range()))
      return 'HTTP 须使用集群 IP。'
  }
  return ''
}

export type NetworkKind = 'prefix' | 'address' | 'group' | 'endpoint'
interface Limits {
  family?: 'ipv4' | 'ipv6'
  within?: readonly string[]
  reserved?: readonly string[]
}

function parseIP(host: string) {
  if (host.includes('%')) return
  if (host.includes(':') && host.includes('.')) {
    const tail = host.slice(host.lastIndexOf(':') + 1)
    if (!ipaddr.IPv4.isValidFourPartDecimal(tail)) return
    const [a, b, c, d] = ipaddr.IPv4.parse(tail).octets
    host = host.slice(0, -tail.length) + ((a << 8) | b).toString(16) + ':' + ((c << 8) | d).toString(16)
  }
  if (!ipaddr.isValid(host) || (!host.includes(':') && !ipaddr.IPv4.isValidFourPartDecimal(host))) return
  const ip = ipaddr.parse(host)
  if (ip instanceof ipaddr.IPv6 && ip.isIPv4MappedAddress()) return
  return ip
}

// Keep the zone unchanged when comparing or serializing host-side IPv6 addresses.
export function socketIP(raw: string, allowZone: boolean) {
  const host = raw.trim()
  const zone = host.indexOf('%')
  const ip = parseIP(zone < 0 ? host : host.slice(0, zone))
  if (!ip || (zone >= 0 && (!allowZone || zone + 1 === host.length || ip.kind() !== 'ipv6'))) return
  return { ip, address: ip.toString() + (zone < 0 ? '' : host.slice(zone)) }
}

export function parseEndpoint(raw: string) {
  const match = /^(udp|tcp):\/\/(?:\[([^\]]+)\]|([^:[\]]+)):(\d+)$/.exec(raw.trim())
  if (!match) return
  const host = match[2] || match[3]
  const parsed = socketIP(host, true)
  const port = Number(match[4])
  if (host !== host.trim() || !parsed || !!match[2] !== (parsed.ip.kind() === 'ipv6') || port < 1 || port > 65535)
    return
  return {
    ip: parsed.ip,
    key: match[1] + '://' + (match[2] ? '[' + parsed.address + ']' : parsed.address) + ':' + port
  }
}

function contained(ip: ipaddr.IPv4 | ipaddr.IPv6, bits: number, ranges: readonly string[]) {
  return ranges.some((range) => {
    range = range.trim()
    if (!ipaddr.isValidCIDR(range)) return false
    const [network, mask] = ipaddr.parseCIDR(range)
    return network.kind() === ip.kind() && mask <= bits && ip.match(network, mask)
  })
}

export function prefixWithin(prefix: string, ranges: string[]) {
  const cidr = prefix.trim()
  if (!ipaddr.isValidCIDR(cidr)) return false
  const [ip, bits] = ipaddr.parseCIDR(cidr)
  return contained(ip, bits, ranges)
}

export function networkErrors(values: string[], kind: NetworkKind, limits: Limits = {}) {
  const seen = new Set<string>()
  return values.map((value) => {
    let host = value.trim(),
      endpoint: ReturnType<typeof parseEndpoint>,
      length: number | undefined
    if (!host) return '请填写此项，或删除空行。'
    if (kind === 'endpoint') {
      endpoint = parseEndpoint(host)
      if (!endpoint) return '请输入 IP 和 1–65535 的端口，IPv6 地址使用方括号。'
    } else if (kind === 'prefix') {
      const match = /^([^/]+)\/(0|[1-9]\d*)$/.exec(host)
      if (!match) return '请填写 CIDR 网段，例如 192.0.2.0/24。'
      host = match[1]
      length = Number(match[2])
    }
    const ip = endpoint?.ip ?? parseIP(host)
    if (!ip) return '请填写有效的 IPv4 或 IPv6 地址。'
    if (limits.family && limits.family !== ip.kind())
      return '地址族应为 ' + (limits.family === 'ipv4' ? 'IPv4。' : 'IPv6。')
    const bits = ip.kind() === 'ipv4' ? 32 : 128
    if (length !== undefined) {
      if (length > bits) return '前缀长度须在 0–' + bits + ' 之间。'
      const addr = ip instanceof ipaddr.IPv4 ? ipaddr.IPv4 : ipaddr.IPv6
      const network = addr.networkAddressFromCIDR(ip.toString() + '/' + length)
      if (network.toString() !== ip.toString()) return '网段应填写为 ' + network + '/' + length + '。'
    }
    if (kind === 'group') {
      if (ip.range() !== 'multicast') return '请填写 IPv4 或 IPv6 组播地址。'
      if (ip instanceof ipaddr.IPv6 && [0, 15].includes(ip.toByteArray()[1] & 15)) return '此 IPv6 组播范围为保留值。'
    }
    if (kind === 'endpoint' && ['multicast', 'unspecified', 'broadcast'].includes(ip.range()))
      return '入口需要可拨号的单播地址。'
    if (limits.reserved && contained(ip, length ?? bits, limits.reserved))
      return '此地址范围已保留给集群成员或任播服务。'
    if (limits.within && !contained(ip, length ?? bits, limits.within)) return '超出允许的地址范围。'
    const key = endpoint?.key ?? ip.toString() + '/' + (length ?? bits)
    if (seen.has(key)) return '此项已存在。'
    seen.add(key)
    return ''
  })
}
