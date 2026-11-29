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
    const bytes = new Uint8Array(await file.arrayBuffer())
    if (selection !== file) return
    if (props.crl && bytes[0] === 0x30) {
      const chunks = []
      for (let i = 0; i < bytes.length; i += 8192) chunks.push(String.fromCharCode(...bytes.subarray(i, i + 8192)))
      const base64 = btoa(chunks.join('')).replace(/.{1,64}/g, '$&\n')
      value.value = '-----BEGIN X509 CRL-----\n' + base64 + '-----END X509 CRL-----\n'
    } else value.value = new TextDecoder().decode(bytes)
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
