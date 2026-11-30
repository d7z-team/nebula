<script setup lang="ts">
import { onBeforeUnmount, ref } from 'vue'
import { NButton, NFormItem, NUpload, type UploadFileInfo } from 'naive-ui'

const props = defineProps<{ label: string; crl?: boolean }>()
const value = defineModel<string>({ required: true })
const error = ref('')
let selection: File | null = null
onBeforeUnmount(() => {
  selection = null
  value.value = ''
})
async function read(files: UploadFileInfo[]) {
  const file = files[0]?.file ?? null
  selection = file
  value.value = ''
  error.value = ''
  if (!file) return
  try {
    const der = props.crl && new Uint8Array(await file.slice(0, 1).arrayBuffer())[0] === 0x30
    if (selection !== file) return
    if (props.crl && file.size > (der ? 16 : 24) * 1024 * 1024) {
      error.value = '文件过大，CRL 的 DER 上限为 16 MiB。'
      return
    }
    let text: string
    if (der) {
      const data = await new Promise<string>((resolve, reject) => {
        const reader = new FileReader()
        reader.onload = () => resolve(String(reader.result))
        reader.onerror = () => reject(reader.error)
        reader.readAsDataURL(file)
      })
      text = '-----BEGIN X509 CRL-----\n' + data.slice(data.indexOf(',') + 1) + '\n-----END X509 CRL-----\n'
    } else text = await file.text()
    if (selection === file) value.value = text
  } catch {
    if (selection === file) error.value = '读取文件失败，请重新选择。'
  }
}
</script>
<template>
  <NFormItem :label="label" :feedback="error" :show-feedback="!!error" :validation-status="error ? 'error' : undefined">
    <NUpload :max="1" :default-upload="false" @update:file-list="read">
      <NButton secondary :aria-label="'选择' + label">选择文件</NButton>
    </NUpload>
  </NFormItem>
</template>
