import { ref, shallowRef } from 'vue'
import { operationError, json, request, type Inventory } from './api'

export const inventory = shallowRef<Inventory>({
  AllowUnknownRevocation: false,
  ServiceURLs: [],
  Issuers: [],
  Members: [],
  Pending: []
})
export const busy = ref(false),
  error = ref(''),
  notice = ref('')
export interface Bundle {
  blob: Blob
  files: Record<string, Uint8Array>
  name: string
}

export async function sync() {
  inventory.value = await json<Inventory>('workspace')
  return inventory.value
}
export async function act<T>(action: () => Promise<T>) {
  if (busy.value) return
  busy.value = true
  error.value = ''
  notice.value = ''
  try {
    return await action()
  } catch (e) {
    error.value = operationError(e)
  } finally {
    busy.value = false
  }
}
export function update(path: string, data: unknown, message = '设置已保存，下一次导出的部署包会使用这些设置。') {
  return act(async () => {
    await request(path, data, 'PUT')
    await sync()
    notice.value = message
  })
}
