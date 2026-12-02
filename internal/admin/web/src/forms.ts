import type { Issuer, RenewalPermission } from './api'

export const nameIssue = (s: string) =>
  s && !/^[a-z0-9_.-]{1,128}$/.test(s) ? '使用 1–128 个小写字母、数字、点、短横线或下划线。' : ''

export function fingerprintIssue(value: string) {
  const text = value.trim()
  return text && !/^[0-9a-f]{64}$/i.test(text) ? '请输入 64 个十六进制字符。' : ''
}

export const options = (values: string[]) => values.map((value) => ({ label: value, value }))

export const date = (value?: string) => (value ? new Date(value).toLocaleString('zh-CN', { hour12: false }) : '—')

export function saveFile(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = name
  a.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export function renewalIssue(policy: RenewalPermission, issuer?: Issuer, requireAddress = true) {
  if (!policy.Enabled) return ''
  if (requireAddress && !issuer?.ServiceURLs?.length) return '缺少证书服务地址'
  if (policy.Until && Date.parse(policy.Until) <= Date.now()) return '请选择未来的时间。'
  return ''
}
