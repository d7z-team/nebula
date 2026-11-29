<script setup lang="ts">
import { ref } from 'vue'
import { NButton, NForm, NFormItem, NInput, NModal } from 'naive-ui'
import { send, unlockPrompt } from '../api'

const props = defineProps<{ prompt: NonNullable<typeof unlockPrompt.value> }>()
const title = '解锁 ' + props.prompt.issuer + ' 的签发私钥'
const password = ref(''),
  error = ref(''),
  submitting = ref(false)

function cancel() {
  if (submitting.value) return
  props.prompt.reject(new Error('已取消解锁，操作未提交。'))
  unlockPrompt.value = null
}
async function unlock() {
  if (!password.value || submitting.value) return
  submitting.value = true
  try {
    const response = await send('issuers/' + encodeURIComponent(props.prompt.issuer) + '/unlock', {
      Password: password.value
    })
    if (!response.ok) {
      error.value = response.status === 400 ? '口令未能解锁这把私钥。' : (await response.text()).trim()
      return
    }
    props.prompt.resolve()
    unlockPrompt.value = null
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    password.value = ''
    submitting.value = false
  }
}
</script>

<template>
  <NModal
    :show="true"
    preset="dialog"
    :title="title"
    :aria-label="title"
    :closable="false"
    :mask-closable="false"
    :close-on-esc="!submitting"
    @update:show="
      (show) => {
        if (!show) cancel()
      }
    "
  >
    <NForm @submit.prevent="unlock">
      <NFormItem
        label="私钥口令"
        :feedback="error"
        :show-feedback="!!error"
        :validation-status="error ? 'error' : undefined"
      >
        <NInput
          v-model:value="password"
          type="password"
          :input-props="{ 'aria-label': '私钥口令', autocomplete: 'current-password' }"
        />
      </NFormItem>
      <div class="form-footer">
        <NButton :disabled="submitting" @click="cancel">取消</NButton>
        <NButton type="primary" attr-type="submit" :loading="submitting" :disabled="!password">解锁并继续</NButton>
      </div>
    </NForm>
  </NModal>
</template>
