import type { Issuer } from './api'

export const nameIssue = (s: string) =>
  s && !/^[a-z0-9_.-]{1,128}$/.test(s) ? '使用 1–128 个小写字母、数字、点、短横线或下划线。' : ''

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

export function issuerChain(issuers: Issuer[], id?: string) {
  const chain: Issuer[] = []
  while (id) {
    const ca = issuers.find((item) => item.ID === id)
    if (!ca) break
    chain.push(ca)
    id = ca.Parent
  }
  return chain
}
