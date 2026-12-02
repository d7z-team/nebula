<script setup lang="ts">
import { computed, ref } from 'vue'
import { NButton, NForm } from 'naive-ui'
import { request, type Issuer, type Member, type RenewalPermission } from '../api'
import { act, busy, inventory, sync } from '../workspace'
import { date, renewalIssue } from '../forms'
import RenewalField from './RenewalField.vue'
import ValueList from './ValueList.vue'
const props = defineProps<{
  member: Member
  role: string
  cluster?: string
  area: 'overview' | 'editor' | 'deployment'
}>()
const emit = defineEmits<{
  edit: []
  cancel: []
  saved: [message: string]
  address: [issuer: Issuer]
  issuer: [id: string]
}>()
const renewalRows = computed(() => {
  const m = props.member
  return [
    {
      role: 'identity',
      label: '节点身份',
      issuer: inventory.value.Issuers.find((i) => i.ID === m.IdentityIssuer),
      leaf: m.Identity,
      policy: m.IdentityRenewal
    },
    {
      role: 'grant',
      label: '集群授权',
      issuer: inventory.value.Issuers.find((i) => i.ID === m.Issuer),
      leaf: m.Grant,
      policy: m.GrantRenewal
    }
  ].filter((r) => r.role === 'identity' || m.Grant)
})
const leafRenewal = computed(() => renewalRows.value.find((r) => r.role === props.role))
const policy = ref<RenewalPermission>({ Enabled: false, ...leafRenewal.value?.policy })
function permissionLabel(value: RenewalPermission, issuer?: Issuer) {
  if (!value.Enabled) return '关闭'
  if (!issuer?.CanIssue) return '向外部服务申请'
  return value.Until && Date.parse(value.Until) <= Date.now() ? '许可已到期' : '已允许'
}
async function editPolicy() {
  const row = leafRenewal.value
  if (!row?.issuer) return
  const enabled = policy.value.Enabled
  const saved = await act(async () => {
    const cluster = props.cluster
    const path = 'members/' + props.member.Peer + '/renewal/' + row.role
    await request(
      path + (row.role === 'grant' && cluster ? '?cluster=' + encodeURIComponent(cluster) : ''),
      policy.value,
      'PUT'
    )
    return sync()
  })
  if (!saved) return
  let message: string
  if (!enabled)
    message = row.issuer.CanIssue
      ? '自动续约已关闭。证书有效至 ' + date(row.leaf?.Expires) + '。'
      : '下次部署将停止向外部服务申请续约。安装新配置后重启。'
  else if (!row.issuer.ServiceURLs?.length) message = '已保存续约设置。配置证书服务地址后，重新导出部署包。'
  else if (row.policy.Enabled && row.issuer.CanIssue) message = '续约许可已在签发端生效。'
  else message = '请重新导出部署包，安装配置后重启节点。'
  emit('saved', message)
}
</script>
<template>
  <section v-if="area === 'deployment'" class="record-section certificate-services" aria-label="证书服务">
    <h3>吊销检查 · {{ inventory.AllowUnknownRevocation ? '允许状态未知' : '强制' }}</h3>
    <dl v-if="member.CRLDistributionPoints?.length">
      <template v-for="point in member.CRLDistributionPoints" :key="point.Issuer + '/' + point.URL">
        <dt>
          <NButton text type="primary" class="record-link" @click="$emit('issuer', point.Issuer)">
            {{ point.Issuer }}
          </NButton>
        </dt>
        <dd>{{ point.URL || '未签入分发点' }}</dd>
      </template>
    </dl>
    <h3>自动续约</h3>
    <dl>
      <template v-for="row in renewalRows" :key="row.role">
        <dt>{{ row.label }}</dt>
        <dd>
          {{ permissionLabel(row.policy, row.issuer) }}
          <template v-if="row.policy.Enabled">
            <ValueList v-if="row.issuer?.ServiceURLs?.length" :values="row.issuer.ServiceURLs" />
            <span v-else class="cell-line">缺少地址</span>
          </template>
        </dd>
      </template>
    </dl>
  </section>
  <NForm v-else-if="area === 'editor' && leafRenewal?.issuer" class="editor-form" @submit.prevent="editPolicy">
    <div class="editor-fields form">
      <RenewalField
        v-model="policy"
        :label="leafRenewal.label"
        :issuer="leafRenewal.issuer"
        @address="(ca) => $emit('address', ca)"
      />
    </div>
    <div class="form-footer">
      <NButton :disabled="busy" @click="$emit('cancel')">取消</NButton>
      <NButton
        attr-type="submit"
        type="primary"
        :disabled="
          busy ||
          !!renewalIssue(policy, leafRenewal.issuer, false) ||
          (policy.Enabled && !leafRenewal.leaf?.Actions?.includes('renew'))
        "
      >
        保存续约设置
      </NButton>
    </div>
  </NForm>
  <template v-else-if="area === 'overview' && leafRenewal">
    <dt>自动续约</dt>
    <dd class="copy-field">
      {{ permissionLabel(leafRenewal.policy, leafRenewal.issuer) }}
      <span v-if="leafRenewal.policy.Until">至 {{ date(leafRenewal.policy.Until) }}</span>
      <NButton
        v-if="leafRenewal.leaf?.Actions?.includes('renew') || leafRenewal.policy.Enabled"
        text
        type="primary"
        @click="$emit('edit')"
      >
        编辑自动续约
      </NButton>
    </dd>
  </template>
</template>

<style scoped>
.certificate-services {
  container-type: inline-size;
}
@container (max-width: 22rem) {
  .certificate-services dl {
    grid-template-columns: minmax(0, 1fr);
    gap: 2px;
  }
  .certificate-services dd + dt {
    margin-top: 6px;
  }
}
</style>
