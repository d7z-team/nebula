<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { NCheckbox, NAlert, NButton, NForm, NFormItem, NInput, NModal } from 'naive-ui'
import { operationError, json, request, type Issuer } from '../api'
import { act, busy, inventory, sync } from '../workspace'
const props = defineProps<{ external?: Issuer }>()
const emit = defineEmits<{ close: [saved?: boolean] }>()
const original = props.external?.ExternalService ?? inventory.value.ServiceURL
const wasOffline = !props.external && inventory.value.Offline
const offline = ref(wasOffline)
const url = ref(original),
  listener = ref<string>(),
  problem = ref(''),
  copied = ref(false)
const clean = computed(() => (offline.value ? '' : url.value.trim()))
const parent = computed(() => inventory.value.Issuers.find((i) => i.ID === props.external?.Parent))
const inherited = computed(() => (parent.value?.KeyState === 'external' ? parent.value.ServiceURL : ''))
const effective = computed(() => clean.value || inherited.value)
const invalid = computed(
  () => !!clean.value && (!/^https:\/\/[^/?#@\\\s]+(?:\/[^?#]*)?$/.test(clean.value) || !URL.canParse(clean.value))
)
const command = computed(
  () =>
    "curl -fsS --globoff -X POST -- '" +
    (effective.value.replace(/\/+$/, '') + '/v1/challenge').replaceAll("'", "'\\''") +
    "'"
)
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
        props.external ? { URL: clean.value } : { URL: clean.value, Offline: offline.value },
        'PUT'
      )
      await sync()
      return true
    } catch (e) {
      problem.value = operationError(e)
    }
  })
  if (saved) emit('close', clean.value !== original || offline.value !== wasOffline)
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
        <NCheckbox v-if="!external" v-model:checked="offline">导出离线部署（仅使用本地拒绝规则）</NCheckbox>
        <NFormItem
          v-if="!offline"
          label="节点访问地址"
          :show-feedback="invalid"
          :validation-status="invalid ? 'error' : undefined"
          feedback="请填写 HTTPS 基址，可包含反向代理路径。"
        >
          <NInput
            v-model:value="url"
            :input-props="{ 'aria-label': '节点访问地址' }"
            :placeholder="
              external ? (inherited ? '继承 ' + inherited : '填写外部服务地址') : 'https://pki.example.org/waysplice'
            "
            clearable
            @update:value="copied = false"
          />
        </NFormItem>
        <dl v-if="!external">
          <dt>本机监听地址</dt>
          <dd>{{ listener === undefined ? '读取中…' : listener || '未启动' }}</dd>
        </dl>
        <template v-if="effective && !invalid">
          <div class="section-heading">
            <strong>测试证书服务连通性</strong>
            <NButton text @click="copy">{{ copied ? '已复制' : '复制命令' }}</NButton>
          </div>
          <code class="probe">{{ command }}</code>
        </template>
      </div>
      <div class="form-footer">
        <NButton @click="emit('close')" :disabled="busy">取消</NButton>
        <NButton type="primary" attr-type="submit" :disabled="invalid || busy">
          {{ offline ? '保存离线设置' : '保存地址' }}
        </NButton>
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
