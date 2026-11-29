<script setup lang="ts">
import { computed, ref } from 'vue'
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
function setDate(value: number | null) {
  timestamp.value = value
  emit('change', value === null ? null : new Date(value).toISOString())
}
function select(value: string) {
  preset.value = value
  if (value === '') {
    timestamp.value = null
    emit('change', undefined)
  } else setDate(value === 'custom' ? timestamp.value : Date.now() + Number(value) * 86400000)
}
</script>
<template>
  <div class="form expiry">
    <div class="grid">
      <NFormItem label="有效期限" :show-feedback="false">
        <NSelect aria-label="有效期限" :value="preset" @update:value="select" :options="choices" />
      </NFormItem>
      <NFormItem v-if="preset === 'custom'" label="本地到期时间" :show-feedback="false">
        <NDatePicker aria-label="本地到期时间" type="datetime" clearable :value="timestamp" @update:value="setDate" />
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
