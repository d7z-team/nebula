<script setup lang="ts">
import { computed, ref, watchEffect } from 'vue'
import { NDatePicker, NFormItem, NSelect } from 'naive-ui'
import { date } from '../forms'

const props = defineProps<{ limit?: string; current?: string; fallback: string }>()
const emit = defineEmits<{ change: [value: string | null | undefined] }>()
const preset = ref(''),
  timestamp = ref<number | null>(null)
const choices = computed(() => [
  { value: '', label: '默认 · ' + props.fallback },
  ...['30', '90', '365'].map((value) => ({ value, label: value + ' 天' })),
  { value: 'custom', label: '指定日期' }
])
const expiry = computed(() => (timestamp.value === null ? null : new Date(Math.floor(timestamp.value / 1000) * 1000)))
const issue = computed(() => {
  if (!expiry.value) return ''
  if (expiry.value.getTime() <= Date.now()) return '请选择未来的到期时间。'
  if (props.limit && expiry.value.getTime() > Date.parse(props.limit)) return '到期时间超过签发上限。'
  return ''
})
watchEffect(() => {
  if (!preset.value) emit('change', undefined)
  else emit('change', issue.value || !expiry.value ? null : expiry.value.toISOString())
})
function selectPreset(value: string) {
  preset.value = value
  if (!value) timestamp.value = null
  else if (value !== 'custom') timestamp.value = Date.now() + Number(value) * 86400000
}
</script>
<template>
  <div class="form expiry">
    <div class="grid">
      <NFormItem
        label="有效期限"
        :feedback="issue"
        :show-feedback="!!issue"
        :validation-status="issue ? 'error' : undefined"
      >
        <NSelect aria-label="有效期限" :value="preset" @update:value="selectPreset" :options="choices" />
      </NFormItem>
      <NFormItem v-if="preset === 'custom'" label="本地到期时间" :show-feedback="false">
        <NDatePicker aria-label="本地到期时间" type="datetime" clearable v-model:value="timestamp" />
      </NFormItem>
      <dl v-else-if="timestamp">
        <dt>到期时间</dt>
        <dd>{{ date(new Date(timestamp).toISOString()) }}</dd>
      </dl>
    </div>
    <dl v-if="current || limit">
      <template v-if="current">
        <dt>当前有效至</dt>
        <dd>{{ date(current) }}</dd>
      </template>
      <template v-if="limit">
        <dt>签发上限</dt>
        <dd>{{ date(limit) }}</dd>
      </template>
    </dl>
  </div>
</template>
<style scoped>
.expiry {
  gap: 6px;
}
.expiry dl {
  margin: 0;
  align-self: center;
}
.expiry :deep(.n-date-picker) {
  width: 100%;
}
</style>
