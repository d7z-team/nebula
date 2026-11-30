<script setup lang="ts">
import { computed, ref } from 'vue'
import { NButton, NForm } from 'naive-ui'
import { request, type Issuer, type Member, type RenewalPermission } from '../api'
import { act, busy, inventory, sync } from '../workspace'
import { date, renewalIssue } from '../forms'
import RecordTable from './RecordTable.vue'
import RenewalField from './RenewalField.vue'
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
      issuer: inventory.value.Issuers.find((i) => i.ID === 'root'),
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
  else if (inventory.value.Offline) message = '续约设置已保存。要让节点自动续约，请切换为在线部署并重新导出。'
  else if (!row.issuer.ServiceURL) message = '已保存续约设置。配置证书服务地址后，重新导出部署包。'
  else if (row.policy.Enabled && row.issuer.CanIssue) message = '续约许可已在签发端生效。'
  else message = '请重新导出部署包，安装配置后重启节点。'
  emit('saved', message)
}
</script>
<template>
  <section v-if="area === 'deployment'" class="record-section">
    <h3>证书服务</h3>
    <p v-if="inventory.Offline">离线部署，仅使用节点本地拒绝规则。</p>
    <RecordTable v-else label="证书服务" :columns="['签发者', '吊销检查地址', '自动续约']">
      <tr v-for="s in member.Services" :key="s.ID">
        <td>
          <NButton text type="primary" class="record-link" @click="$emit('issuer', s.ID)">{{ s.ID }}</NButton>
          <small v-if="!s.OnPath" class="cell-line">补充站点</small>
        </td>
        <td>{{ s.Service || '缺少服务地址' }}</td>
        <td>
          <template v-for="r in renewalRows.filter((row) => row.issuer?.ID === s.ID)" :key="r.role">
            {{ r.label }} · {{ r.policy.Enabled && !s.Service ? '缺少地址' : permissionLabel(r.policy, r.issuer) }}
          </template>
          <span v-if="!renewalRows.some((r) => r.issuer?.ID === s.ID)">—</span>
        </td>
      </tr>
    </RecordTable>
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
