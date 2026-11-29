<script setup lang="ts">
import { computed, ref } from 'vue'
import { NAutoComplete, NFormItem, NInput, NSelect } from 'naive-ui'
import type { Membership } from '../api'
import { prefixWithin } from '../network-fields'

const props = defineProps<{
  index: number
  gateways: Membership[]
  destinations: string[]
  prefixError?: string
  viaError?: string
}>()
const prefix = defineModel<string>('prefix', { required: true })
const via = defineModel<string>('via')
const manual = ref(false)
const matches = computed(() =>
  props.gateways
    .filter((g) => prefixWithin(prefix.value, g.AdvertisedRoutes || []))
    .map(({ Grant, Addresses: a }) => {
      const address =
        via.value === a.ipv4 || via.value === a.ipv6 ? via.value : prefix.value.includes(':') ? a.ipv6 : a.ipv4
      return { label: Grant.Name + ' · ' + address, value: address }
    })
    .sort((a, b) => a.label.localeCompare(b.label))
)
const choices = computed(() => [
  { label: '自动发现', value: '' },
  ...(matches.value.length
    ? [{ type: 'group' as const, label: '固定到节点', key: 'nodes', children: matches.value }]
    : []),
  { label: '手动指定 IP', value: 'manual' }
])
const selection = computed(() =>
  via.value === undefined
    ? ''
    : !manual.value && matches.value.some((m) => m.value === via.value)
      ? via.value
      : 'manual'
)
function choose(value: string) {
  manual.value = value === 'manual'
  via.value = manual.value ? via.value || '' : value || undefined
}
</script>
<template>
  <div class="grid import-route">
    <NFormItem
      label="目的网段"
      :feedback="prefixError"
      :show-feedback="!!prefixError"
      :validation-status="prefixError ? 'error' : undefined"
    >
      <NAutoComplete
        v-model:value="prefix"
        :input-props="{ 'aria-label': '目的网段 ' + (index + 1), spellcheck: false }"
        placeholder="选择或输入 CIDR"
        :get-show="() => true"
        :show-empty="false"
        :options="destinations.filter((p) => p.includes(prefix.trim().toLowerCase()))"
      />
    </NFormItem>
    <NFormItem
      label="网关"
      :feedback="viaError"
      :show-feedback="!!viaError"
      :validation-status="viaError ? 'error' : undefined"
    >
      <div class="gateway">
        <NSelect
          :aria-label="'网关 ' + (index + 1)"
          filterable
          :options="choices"
          :value="selection"
          @update:value="choose"
        />
        <NInput
          v-if="selection === 'manual'"
          :value="via"
          placeholder="网关集群 IPv4 或 IPv6"
          :input-props="{ 'aria-label': '网关主地址 ' + (index + 1), spellcheck: false }"
          @update:value="
            (v) => {
              manual = true
              via = v
            }
          "
        />
      </div>
    </NFormItem>
  </div>
</template>
<style scoped>
.import-route,
.gateway {
  width: 100%;
  min-width: 0;
}
.import-route {
  margin-inline-end: 4px;
}
.gateway {
  display: grid;
  gap: 6px;
}
</style>
