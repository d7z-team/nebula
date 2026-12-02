<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { NCheckbox, NAlert, NButton, NForm, NModal } from 'naive-ui'
import { operationError, json, request, type Issuer } from '../api'
import { act, busy, inventory, sync } from '../workspace'
import { certificateURLIssue } from '../network-fields'
import NetworkList from './NetworkList.vue'
import ValueList from './ValueList.vue'
const props = defineProps<{ external?: Issuer }>()
const emit = defineEmits<{ close: [saved?: boolean] }>()
const original = [...((props.external ? props.external.ExternalServices : inventory.value.ServiceURLs) ?? [])]
const wasOptional = !props.external && inventory.value.AllowUnknownRevocation
const optional = ref(wasOptional)
const urls = ref(original.length ? [...original] : ['']),
  listener = ref<string>(),
  problem = ref(''),
  copied = ref(false)
const clean = computed(() => [...new Set(urls.value.map((url) => url.trim().replace(/\/+$/, '')).filter(Boolean))])
const parent = computed(() => inventory.value.Issuers.find((i) => i.ID === props.external?.Parent))
const inherited = computed(() => (parent.value?.KeyState === 'external' ? parent.value.ServiceURLs || [] : []))
const effective = computed(() => (clean.value.length ? clean.value : inherited.value))
const errors = computed(() => urls.value.map((url) => certificateURLIssue(url)))
const invalid = computed(() => errors.value.some(Boolean))
const command = computed(() => {
  const base = effective.value.find((url) => url.startsWith('https://'))
  return base
    ? "curl -fsS --globoff -X POST -- '" + (base.replace(/\/+$/, '') + '/v1/challenge').replaceAll("'", "'\\''") + "'"
    : ''
})
watch(clean, () => (copied.value = false))
onMounted(async () => {
  if (!props.external) {
    try {
      listener.value = await json<string>('listener')
    } catch (e) {
      problem.value = operationError(e)
    }
  }
})
async function save() {
  if (invalid.value) return
  const saved = await act(async () => {
    try {
      await request(
        props.external ? 'issuers/' + props.external.ID + '/service' : 'workspace/service',
        props.external ? { URLs: clean.value } : { URLs: clean.value, AllowUnknownRevocation: optional.value },
        'PUT'
      )
      await sync()
      return true
    } catch (e) {
      problem.value = operationError(e)
    }
  })
  if (saved) emit('close', JSON.stringify(clean.value) !== JSON.stringify(original) || optional.value !== wasOptional)
}
async function copy() {
  try {
    await navigator.clipboard.writeText(command.value)
    copied.value = true
  } catch (e) {
    problem.value = operationError(e)
  }
}
</script>
<template>
  <NModal
    show
    preset="card"
    class="editor-modal compact"
    content-class="editor-body"
    :content-style="{ padding: 0 }"
    :title="external ? external.Name + ' · 外部证书服务' : '证书服务'"
    role="dialog"
    aria-label="证书服务"
    :mask-closable="false"
    :closable="!busy"
    :close-on-esc="!busy"
    @update:show="
      (show) => {
        if (!show) emit('close')
      }
    "
  >
    <NForm class="editor-form" @submit.prevent="save">
      <div class="editor-fields form">
        <NAlert v-if="problem" type="error">{{ problem }}</NAlert>
        <NCheckbox v-if="!external" v-model:checked="optional">允许吊销状态未知</NCheckbox>
        <NetworkList
          label="节点访问地址"
          placeholder="http://10.13.0.10:8080 或 https://pki.example.org"
          v-model="urls"
          :errors="errors"
        />
        <ValueList v-if="!clean.length && inherited.length" :values="inherited" />
        <dl v-if="!external">
          <dt>本机监听地址</dt>
          <dd>{{ listener === undefined ? '读取中…' : listener || '未启动' }}</dd>
        </dl>
        <template v-if="command && !invalid">
          <div class="section-heading">
            <strong>测试外部入口</strong>
            <NButton text @click="copy">{{ copied ? '已复制' : '复制命令' }}</NButton>
          </div>
          <code class="probe">{{ command }}</code>
        </template>
      </div>
      <div class="form-footer">
        <NButton @click="emit('close')" :disabled="busy">取消</NButton>
        <NButton type="primary" attr-type="submit" :disabled="invalid || busy">保存地址</NButton>
      </div>
    </NForm>
  </NModal>
</template>
<style scoped>
.probe {
  overflow-wrap: anywhere;
  user-select: all;
}
</style>
