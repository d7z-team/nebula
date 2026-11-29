<script setup lang="ts">
import { NButton, NText, NInput, NInputGroup, NSelect, NTag } from 'naive-ui'
import { computed, nextTick, useId } from 'vue'
import { parseEndpoint } from '../network-fields'
import { Plus, Trash2 } from '@lucide/vue'
const props = defineProps<{
  label: string
  placeholder: string
  errors: string[]
  endpoint?: boolean
  inherited?: readonly string[] | null
  archived?: readonly string[]
}>()
const model = defineModel<string[]>({ required: true })
const listID = useId()
const protocols = [
  { label: 'UDP', value: 'udp' },
  { label: 'TCP', value: 'tcp' }
]
const rows = computed(() => {
  const local = props.archived ? [] : model.value
  let shared: readonly string[] = []
  if (props.archived) {
    shared = [...new Set(props.archived.map((raw) => parseEndpoint(raw)?.key ?? raw))]
  } else if (props.inherited?.length) {
    const localKeys = new Set(local.map((raw) => parseEndpoint(raw)?.key))
    shared = props.inherited.filter((raw) => !localKeys.has(parseEndpoint(raw)?.key))
  }
  return [...local, ...shared].map((value, index) => {
    const separator = props.endpoint ? value.indexOf('://') : -1
    const source = index < local.length ? '' : props.archived ? '归档快照' : '集群默认'
    return {
      key: source ? value : index,
      source,
      protocol: separator < 0 ? 'udp' : value.slice(0, separator),
      address: separator < 0 ? value : value.slice(separator + 3)
    }
  })
})
function setProtocol(index: number, protocol: string) {
  replace(index, protocol + '://' + rows.value[index].address)
}
async function add() {
  const id = listID + '-entry-' + model.value.length
  model.value = [...model.value, props.endpoint ? 'udp://' : '']
  await nextTick()
  document.getElementById(id)?.focus()
}
function replace(index: number, ...entries: string[]) {
  if (rows.value[index].source) return
  const next = [...model.value]
  next.splice(index, 1, ...entries)
  model.value = next
}
function edit(index: number, raw: string) {
  const protocol = rows.value[index].protocol
  replace(index, props.endpoint && !raw.includes('://') ? protocol + '://' + raw : raw)
}
function paste(event: ClipboardEvent, index: number) {
  const entries = event.clipboardData
    ?.getData('text')
    .trim()
    .split(/[\s,，]+/)
    .filter(Boolean)
  if (!entries || entries.length < 2) return
  event.preventDefault()
  const protocol = rows.value[index].protocol
  replace(index, ...entries.map((r) => (props.endpoint && !r.includes('://') ? protocol + '://' + r : r)))
}
</script>
<template>
  <div class="network-list" role="group" :aria-label="label">
    <div class="field-label">{{ label }}</div>
    <div class="list-row" v-for="(row, index) in rows" :key="row.key">
      <div class="network-entry">
        <NInputGroup class="network-row">
          <NSelect
            v-if="endpoint"
            class="protocol"
            :aria-label="label + '协议 ' + (index + 1)"
            :disabled="row.source ? true : undefined"
            :options="protocols"
            :value="row.protocol"
            @update:value="setProtocol(index, $event)"
          />
          <NInput
            :readonly="!!row.source"
            :status="!row.source && errors[index] ? 'error' : undefined"
            :value="row.address"
            :placeholder="placeholder"
            :input-props="{
              id: listID + '-entry-' + index,
              'aria-label': label + (row.source ? '（' + row.source + '）' : '') + ' ' + (index + 1),
              'aria-invalid': !row.source && !!errors[index],
              'aria-describedby': !row.source && errors[index] ? listID + index : undefined,
              spellcheck: false
            }"
            @update:value="(v) => edit(index, v)"
            @paste="!row.source && paste($event, index)"
          />
        </NInputGroup>
        <NText v-if="!row.source && errors[index]" type="error" :id="listID + index" class="row-error">
          {{ errors[index] }}
        </NText>
      </div>
      <NTag v-if="row.source" class="row-source" size="small" :bordered="false">{{ row.source }}</NTag>
      <NButton v-else quaternary :aria-label="'删除' + label + ' ' + (index + 1)" @click="replace(index)">
        <template #icon><Trash2 /></template>
      </NButton>
    </div>
    <span v-if="archived && !rows.length">未配置</span>
    <NButton v-if="!archived" secondary size="small" @click="add">
      <template #icon><Plus /></template>
      添加{{ label }}
    </NButton>
  </div>
</template>
<style scoped>
.network-list {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  justify-items: start;
  gap: 6px 8px;
}
.network-list > * {
  grid-column: 1 / -1;
}
.list-row {
  display: grid;
  grid-template-columns: subgrid;
  align-items: start;
  width: 100%;
}
.row-source {
  align-self: center;
  font-size: 0.8rem;
  white-space: nowrap;
}
.list-row > .n-button {
  justify-self: center;
}
.field-label {
  font-size: 0.92rem;
}
.network-row {
  display: flex;
  width: 100%;
}
.network-row .protocol {
  flex: 0 0 69px;
}
.network-row .n-input,
.network-entry {
  flex: 1;
  min-width: 0;
}
</style>
