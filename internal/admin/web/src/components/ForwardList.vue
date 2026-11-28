<script setup lang="ts">
import { computed, ref } from 'vue'
import { NButton, NFormItem, NInput, NSelect, NText } from 'naive-ui'
import { Plus, Minus } from '@lucide/vue'
import { socketIP } from '../network-fields'
import type { Forward } from '../api'

const props = defineProps<{
  mesh?: boolean
  initial?: Forward[] | null
  primaryAddresses: string[]
  vips: string[]
}>()
const title = props.mesh ? '向集群提供本机服务' : '从本机访问集群服务'
const listenLabel = props.mesh ? '集群监听地址' : '宿主监听地址'
const targetLabel = props.mesh ? '宿主目标地址' : '集群目标地址'
const protocols = [
  { label: 'TCP', value: 'tcp' },
  { label: 'UDP', value: 'udp' }
]
const primary = computed(() =>
  props.primaryAddresses.map((ip) => socketIP(ip, false)?.address).filter((ip): ip is string => !!ip)
)
const listenOptions = computed(() => [
  { label: '双栈主地址', value: '' },
  ...primary.value.map((value) => ({ label: value + '（主地址）', value })),
  ...props.vips.flatMap((raw) => {
    const value = socketIP(raw, false)?.address
    return value ? [{ label: value + '（任播）', value }] : []
  })
])
function splitSocket(socket: string) {
  const i = socket.lastIndexOf(':')
  return [socket.slice(0, i).replace(/^\[|\]$/g, ''), socket.slice(i + 1)]
}
const rows = ref(
  (props.initial || []).map((f) => {
    const [listen, listenPort] = splitSocket(f.Listen),
      [target, targetPort] = splitSocket(f.Target)
    return { protocol: f.Protocol, listen, listenPort, target, targetPort }
  })
)
function add() {
  rows.value.push({
    protocol: 'tcp',
    listen: props.mesh ? '' : '127.0.0.1',
    listenPort: '',
    target: props.mesh ? '127.0.0.1' : '',
    targetPort: ''
  })
}
function joinSocket(ip: string, port: string) {
  ip = ip.trim()
  return (ip.includes(':') ? '[' + ip + ']' : ip) + ':' + Number(port)
}
const rules = computed(() =>
  rows.value.map((r) => ({
    Protocol: r.protocol,
    Listen: joinSocket(r.listen, r.listenPort),
    Target: joinSocket(r.target, r.targetPort)
  }))
)
const errors = computed(() => {
  const bound: { protocol: string; port: number; ip: string }[] = []
  return rows.value.map((r) => {
    const listen = socketIP(r.listen, !props.mesh),
      target = socketIP(r.target, !!props.mesh)
    const dual = !!props.mesh && r.listen === ''
    if (!dual && (!listen || listen.ip.range() === 'multicast')) return '请填写有效的监听地址。'
    if (props.mesh && !dual && !listenOptions.value.some((o) => o.value === listen?.address))
      return '此监听地址已停用，请重新选择。'
    const port = Number(r.listenPort)
    if (!/^\d+$/.test(r.listenPort) || port > 65535 || (dual && port === 0))
      return dual ? '双栈监听端口须在 1–65535 之间。' : '监听端口须在 0–65535 之间。'
    if (!target || ['multicast', 'unspecified'].includes(target.ip.range())) return '请填写目标服务的具体 IP 地址。'
    if (!/^\d+$/.test(r.targetPort) || Number(r.targetPort) < 1 || Number(r.targetPort) > 65535)
      return '目标端口须在 1–65535 之间。'
    const ip = listen?.address ?? ''
    const conflict =
      port > 0 &&
      bound.some((b) => {
        if (b.protocol !== r.protocol || b.port !== port) return false
        if (b.ip === ip) return true
        if (props.mesh) return (dual && primary.value.includes(b.ip)) || (!b.ip && primary.value.includes(ip))
        return (
          b.ip.includes(':') === ip.includes(':') && [ip, b.ip].some((v) => ['0.0.0.0', '::'].includes(v.split('%')[0]))
        )
      })
    if (conflict) return '此协议的监听地址和端口已被占用。'
    bound.push({ protocol: r.protocol, port, ip })
    return ''
  })
})
defineExpose({ rules, invalid: computed(() => errors.value.some(Boolean)) })
</script>
<template>
  <div role="group" :aria-label="title" class="forward-list">
    <div class="field-label">{{ title }}</div>
    <div
      class="forward-rule"
      v-for="(row, index) in rows"
      :key="index"
      role="group"
      :aria-label="title + ' ' + (index + 1)"
    >
      <div class="toolbar">
        <NSelect aria-label="转发协议" v-model:value="row.protocol" :options="protocols" />
        <NButton quaternary :aria-label="'删除' + title + ' ' + (index + 1)" @click="rows.splice(index, 1)">
          <template #icon><Minus /></template>
        </NButton>
      </div>
      <div class="socket">
        <NFormItem :label="listenLabel" :show-feedback="false">
          <NSelect v-if="mesh" :aria-label="listenLabel" v-model:value="row.listen" :options="listenOptions" />
          <NInput v-else v-model:value="row.listen" :input-props="{ 'aria-label': listenLabel, spellcheck: false }" />
        </NFormItem>
        <NFormItem label="监听端口" :show-feedback="false">
          <NInput v-model:value="row.listenPort" :input-props="{ 'aria-label': '监听端口', inputmode: 'numeric' }" />
        </NFormItem>
        <NFormItem :label="targetLabel" :show-feedback="false">
          <NInput v-model:value="row.target" :input-props="{ 'aria-label': targetLabel, spellcheck: false }" />
        </NFormItem>
        <NFormItem label="目标端口" :show-feedback="false">
          <NInput v-model:value="row.targetPort" :input-props="{ 'aria-label': '目标端口', inputmode: 'numeric' }" />
        </NFormItem>
      </div>
      <NText v-if="errors[index]" type="error">{{ errors[index] }}</NText>
    </div>
    <NButton secondary size="small" @click="add">
      <template #icon><Plus /></template>
      添加{{ mesh ? '集群监听' : '宿主监听' }}
    </NButton>
  </div>
</template>
<style scoped>
.forward-list {
  display: grid;
  justify-items: start;
  gap: 8px;
}
.forward-rule {
  width: 100%;
  display: grid;
  gap: 6px;
  min-width: 0;
  padding-block: 4px;
  padding-left: 10px;
  border-left: 2px solid #d8dfd7;
}
.toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
}
.toolbar .n-select {
  max-width: 6rem;
}
.socket {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(5em, 6em);
  gap: 8px 12px;
}
</style>
