<script setup lang="ts">
import { watch } from 'vue'
import { NButton, NDatePicker, NFormItem, NSwitch } from 'naive-ui'
import type { Issuer, RenewalPermission } from '../api'
import { renewalIssue } from '../forms'
import ValueList from './ValueList.vue'
const props = defineProps<{ issuer: Issuer; label: string }>()
const policy = defineModel<RenewalPermission>({ required: true })
defineEmits<{ address: [issuer: Issuer] }>()
watch(
  () => props.issuer.CanIssue,
  (local) => {
    if (!local && policy.value.Until) policy.value = { Enabled: policy.value.Enabled }
  }
)
</script>
<template>
  <div class="renewal-field" role="group" :aria-label="label">
    <div class="section-heading">
      <strong>{{ label }}</strong>
      <NSwitch
        :value="policy.Enabled"
        :aria-label="label + '自动续约'"
        @update:value="(enabled) => (policy = { Enabled: enabled })"
      />
    </div>
    <div v-if="policy.Enabled" class="renewal-source">
      <div class="section-heading">
        <span>{{ issuer.Name }} · {{ issuer.CanIssue ? '本机签发' : '向外部服务申请' }}</span>
        <NButton text type="primary" @click="$emit('address', issuer)">设置地址</NButton>
      </div>
      <ValueList v-if="issuer.ServiceURLs?.length" :values="issuer.ServiceURLs" />
      <span v-else>缺少证书服务地址</span>
    </div>
    <NFormItem
      v-if="policy.Enabled && issuer.CanIssue"
      label="新证书最晚到期日"
      :show-feedback="!!renewalIssue(policy, issuer, false)"
      feedback="请选择未来的时间。"
    >
      <NDatePicker
        type="datetime"
        clearable
        placeholder="受签发链有效期限制"
        :value="policy.Until ? Date.parse(policy.Until) : null"
        @update:value="(v) => (policy = { Enabled: true, Until: v === null ? null : new Date(v).toISOString() })"
      />
    </NFormItem>
  </div>
</template>
<style scoped>
.renewal-field {
  display: grid;
  gap: 0.45rem;
}
.renewal-source {
  display: grid;
  gap: 0.35rem;
  overflow-wrap: anywhere;
}
</style>
