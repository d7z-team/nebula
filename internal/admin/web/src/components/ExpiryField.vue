<script setup lang="ts">
import { computed, ref } from 'vue'
import { NDatePicker, NSelect } from 'naive-ui'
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
  <fieldset>
    <legend>证书到期时间</legend>
    <div class="grid">
      <label>
        有效期限
        <NSelect aria-label="有效期限" :value="preset" @update:value="select" :options="choices" />
      </label>
      <label v-if="preset === 'custom'">
        本地到期时间
        <NDatePicker aria-label="本地到期时间" type="datetime" clearable :value="timestamp" @update:value="setDate" />
      </label>
      <p v-else-if="timestamp">到期时间 {{ date(new Date(timestamp).toISOString()) }}</p>
    </div>
    <p v-if="current">当前有效至 {{ date(current) }}</p>
    <p v-if="limit">签发上限 {{ date(limit) }}</p>
  </fieldset>
</template>
