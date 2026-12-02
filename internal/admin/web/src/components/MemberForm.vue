<script setup lang="ts">
import { computed, ref, reactive, watch } from 'vue'
import { NInput, NButton, NSelect, NForm, NFormItem, NCollapse, NCollapseItem } from 'naive-ui'
import CredentialFile from './CredentialFile.vue'
import DeploymentFields from './DeploymentFields.vue'
import ExpiryField from './ExpiryField.vue'
import NetworkList from './NetworkList.vue'
import { networkErrors, socketIP } from '../network-fields'
import RenewalField from './RenewalField.vue'
import { fingerprintIssue, nameIssue, renewalIssue } from '../forms'
import type { RenewalPermission, Member, Issuer, MemberInput, MemberSummary } from '../api'
const props = defineProps<{
  issuers: Issuer[]
  members: MemberSummary[]
  busy: boolean
  member?: Member
  kind: 'identity' | 'grant' | 'pair' | 'change' | 'reissue' | 'readmit'
  initialIssuer?: Issuer
  initialCluster?: string
}>()
const emit = defineEmits<{ submit: [data: MemberInput, cluster: string]; cancel: []; address: [issuer: Issuer] }>()
const known = props.member,
  identity = props.kind === 'identity' || props.kind === 'reissue',
  readmit = props.kind === 'readmit',
  savedCSR = known?.HasCSR && props.kind !== 'reissue',
  grant = props.kind === 'grant' || props.kind === 'change' || readmit,
  change = props.kind === 'change'
const eligible = computed(() =>
  props.issuers.filter(
    (i) =>
      i.Role === 'cluster' &&
      !i.Issue &&
      !i.Archived &&
      !(grant && !known?.Grant && known?.Memberships?.some((m) => m.Cluster === i.ID))
  )
)
const selectedCluster = ref(
  eligible.value.some((i) => i.ID === props.initialCluster)
    ? props.initialCluster!
    : eligible.value.length === 1
      ? eligible.value[0].ID
      : ''
)
const cluster = computed(() => eligible.value.find((i) => i.ID === selectedCluster.value))
const limits = (!known && props.kind === 'pair') || (grant && (!known?.Grant || change || readmit))
const method = ref(savedCSR ? 'saved' : 'csr'),
  expiry = ref<string | null>(),
  deploy = ref<InstanceType<typeof DeploymentFields>>()
const initialCA = props.initialIssuer
const grantIssuer =
  selectedCluster.value && initialCA?.Cluster === selectedCluster.value ? initialCA.ID : selectedCluster.value
const form = reactive({
  IdentityIssuer: known?.IdentityIssuer || (initialCA?.Role === 'identity-ca' ? initialCA.ID : 'root'),
  Name: readmit || change ? known?.Grant?.SignedName || '' : known?.Name || '',
  Issuer: !readmit && known?.Grant ? known.Issuer : grantIssuer,
  IPv4: readmit ? '' : known?.Addresses?.ipv4 || '',
  IPv6: readmit ? '' : known?.Addresses?.ipv6 || '',
  routes: readmit ? [] : [...(known?.Routes || [])],
  vips: readmit ? [] : [...(known?.VIPs || [])],
  CSR: '',
  Fingerprint: '',
  NodePEM: '',
  GrantPEM: ''
})
const signer = computed(() => props.issuers.find((i) => i.ID === form.Issuer))
const identityCA = computed(() => props.issuers.find((c) => c.ID === form.IdentityIssuer))
const signingCAs = computed(() =>
  identity ? [identityCA.value] : grant ? [signer.value] : [identityCA.value, signer.value]
)
const external = computed(() => signingCAs.value.some((ca) => !ca?.CanIssue))
const expiryLimit = computed(() => {
  let limit: string | undefined
  for (const ca of signingCAs.value) {
    const end = ca?.Limits?.Expires
    if (end && (!limit || Date.parse(end) < Date.parse(limit))) limit = end
  }
  return limit
})
watch(
  external,
  (v) => {
    method.value = v ? 'import' : savedCSR ? 'saved' : 'csr'
  },
  { immediate: true }
)
const methods = computed(() =>
  external.value
    ? [{ value: 'import', label: '导入已签发证书' }]
    : [
        ...(savedCSR ? [{ value: 'saved', label: '使用已登记的签发申请' }] : []),
        { value: 'csr', label: '上传签发申请（CSR）' },
        ...(!known && props.kind === 'pair' ? [{ value: 'generate', label: '生成节点私钥并签发' }] : []),
        { value: 'import', label: '导入已签发证书' }
      ]
)
const identityPolicy = ref<RenewalPermission>({ Enabled: false }),
  grantPolicy = ref<RenewalPermission>({ Enabled: false })
const newIdentity = !known && (identity || props.kind === 'pair')
const newGrant = props.kind === 'pair' || readmit || (props.kind === 'grant' && !known?.Grant)
const needsCluster = !identity && !known?.Grant
watch(selectedCluster, (id) => {
  form.Issuer = id
})
const editLimits = computed(() => limits && (method.value !== 'import' || change))
function primaryError(family: 'IPv4' | 'IPv6') {
  if (!editLimits.value) return ''
  const address = form[family].trim()
  if (!address) return change ? '修改授权时请填写主地址。' : ''
  const [issue] = networkErrors([address], 'address', {
    family: family === 'IPv4' ? 'ipv4' : 'ipv6',
    within: signer.value?.Prefixes || [],
    reserved: cluster.value?.Pools || []
  })
  if (issue || !change) return issue
  const ip = socketIP(address, false)?.address
  const route = known?.Settings.Routes.Accept?.find((r) => r.via && r.via === ip)
  return route ? '请先调整前往 ' + route.prefix + ' 的固定网关。' : ''
}
const errors = computed(() => ({
  identityRenewal: newIdentity && renewalIssue(identityPolicy.value, identityCA.value),
  grantRenewal: newGrant && renewalIssue(grantPolicy.value, signer.value),
  name: !known || change || readmit ? nameIssue(form.Name) : '',
  fingerprint: method.value === 'csr' ? fingerprintIssue(form.Fingerprint) : '',
  IPv4: primaryError('IPv4'),
  IPv6: primaryError('IPv6'),
  routes: editLimits.value ? networkErrors(form.routes, 'prefix', { within: signer.value?.Routes || [] }) : [],
  vips: editLimits.value ? networkErrors(form.vips, 'address', { within: signer.value?.Pools || [] }) : []
}))
const invalid = computed(
  () =>
    (!identity && (!cluster.value || !form.Issuer)) ||
    (method.value !== 'import' && expiry.value === null) ||
    Object.values(errors.value).flat().some(Boolean) ||
    deploy.value?.invalid
)
function submit() {
  if (invalid.value) return
  const data: MemberInput = {
    IdentityIssuer: form.IdentityIssuer,
    Name: form.Name,
    Issuer: form.Issuer,
    IdentityOnly: identity,
    Generate: method.value === 'generate',
    not_after: method.value === 'import' ? undefined : expiry.value || undefined,
    ...deploy.value?.values()
  }
  if (newIdentity) data.IdentityRenewal = identityPolicy.value
  if (newGrant) data.GrantRenewal = grantPolicy.value
  if (editLimits.value) {
    data.Routes = form.routes.map((r) => r.trim())
    data.VIPs = form.vips.map((v) => v.trim())
    if (form.IPv4) data.IPv4 = form.IPv4.trim()
    if (form.IPv6) data.IPv6 = form.IPv6.trim()
  }
  if (method.value === 'csr') Object.assign(data, { CSR: form.CSR, Fingerprint: form.Fingerprint.trim() })
  if (method.value === 'import') {
    data.NodePEM = form.NodePEM
    data.GrantPEM = form.GrantPEM
  }
  emit('submit', data, identity ? '' : selectedCluster.value)
}
</script>
<template>
  <NForm class="editor-form" :disabled="busy" @submit.prevent="submit">
    <div class="editor-fields form">
      <NFormItem v-if="newIdentity && issuers.some((i) => i.Role === 'identity-ca')" label="身份签发者">
        <NSelect
          aria-label="身份签发者"
          v-model:value="form.IdentityIssuer"
          :options="
            issuers
              .filter((i) => ['root', 'identity-ca'].includes(i.Role) && !i.Archived && !i.Issue)
              .map((i) => ({ label: i.Name, value: i.ID }))
          "
        />
      </NFormItem>
      <NFormItem v-if="needsCluster" label="目标集群" :show-feedback="false">
        <NSelect
          aria-label="目标集群"
          v-model:value="selectedCluster"
          placeholder="选择集群"
          :options="eligible.map((i) => ({ label: i.Name, value: i.ID }))"
        />
      </NFormItem>
      <div v-if="!member || limits" class="grid">
        <NFormItem
          label="证书名称"
          :feedback="errors.name"
          :validation-status="errors.name ? 'error' : undefined"
          :show-feedback="!!errors.name"
        >
          <NInput v-model:value="form.Name" :input-props="{ required: true }" placeholder="edge-01" />
        </NFormItem>
        <NFormItem v-if="limits" label="授权签发者" :show-feedback="false">
          <NSelect
            aria-label="授权签发者"
            v-model:value="form.Issuer"
            :options="
              issuers
                .filter((i) => i.Cluster === selectedCluster && !i.Archived && !i.Issue)
                .map((i) => ({ value: i.ID, label: i.Name }))
            "
          />
        </NFormItem>
      </div>
      <NFormItem label="签发方式" :show-feedback="false">
        <NSelect aria-label="签发方式" v-model:value="method" :options="methods" />
      </NFormItem>
      <template v-if="method === 'csr'">
        <CredentialFile label="签发申请文件（CSR）" v-model="form.CSR" />
        <NFormItem
          label="已核对的公钥指纹（SHA-256）"
          :feedback="errors.fingerprint || '通过独立的可信渠道向申请方核对指纹。'"
          :validation-status="errors.fingerprint ? 'error' : undefined"
        >
          <NInput
            v-model:value="form.Fingerprint"
            placeholder="64 个十六进制字符"
            :input-props="{ required: true, spellcheck: false, 'aria-label': '已核对的公钥指纹（SHA-256）' }"
          />
        </NFormItem>
      </template>
      <template v-if="method === 'import'">
        <CredentialFile v-if="!grant" label="节点身份证书（PEM）" v-model="form.NodePEM" />
        <CredentialFile v-if="!identity" label="集群授权证书（PEM）" v-model="form.GrantPEM" />
      </template>
      <div v-if="editLimits" class="form">
        <div class="grid">
          <NFormItem
            v-for="family in ['IPv4', 'IPv6'] as const"
            :key="family"
            :label="family"
            :feedback="errors[family]"
            :validation-status="errors[family] ? 'error' : undefined"
            :show-feedback="!!errors[family]"
          >
            <NInput
              v-model:value="form[family]"
              :input-props="{ 'aria-label': family }"
              :placeholder="change ? undefined : '自动分配'"
            />
          </NFormItem>
        </div>
        <NetworkList
          label="允许节点发布的网段"
          placeholder="192.0.2.0/24"
          v-model="form.routes"
          :errors="errors.routes"
        />
        <NetworkList
          label="允许节点使用的任播地址"
          placeholder="192.0.2.80"
          v-model="form.vips"
          :errors="errors.vips"
        />
      </div>
      <ExpiryField
        v-if="method !== 'import'"
        fallback="三个月，最长至签发链到期"
        :current="identity ? member?.Identity.Expires : !readmit ? member?.Grant?.Expires : undefined"
        :limit="expiryLimit"
        @change="(v) => (expiry = v)"
      />
      <section v-if="newIdentity || newGrant" class="form">
        <h3>自动续约</h3>
        <RenewalField
          v-if="newIdentity && identityCA"
          v-model="identityPolicy"
          label="节点身份"
          :issuer="identityCA"
          @address="(ca) => $emit('address', ca)"
        />
        <RenewalField
          v-if="newGrant && signer"
          v-model="grantPolicy"
          label="集群授权"
          :issuer="signer"
          @address="(ca) => $emit('address', ca)"
        />
      </section>
      <NCollapse v-if="(kind === 'pair' || newGrant) && cluster" display-directive="show">
        <NCollapseItem name="deployment">
          <template #header>
            部署设置
            <span v-if="deploy?.invalid" class="form-issue">有待修正的字段</span>
          </template>
          <DeploymentFields
            ref="deploy"
            :members="members"
            :cluster="cluster"
            :key="selectedCluster"
            :primary-addresses="editLimits ? [form.IPv4, form.IPv6] : []"
            :routes="editLimits ? form.routes : undefined"
            :vips="editLimits ? form.vips : undefined"
          />
        </NCollapseItem>
      </NCollapse>
    </div>
    <div class="form-footer">
      <NButton :disabled="busy" @click="$emit('cancel')">取消</NButton>
      <NButton
        type="primary"
        attr-type="submit"
        :disabled="
          busy ||
          invalid ||
          (method === 'csr' && (!form.CSR || !form.Fingerprint.trim())) ||
          (method === 'import' && ((!grant && !form.NodePEM) || (!identity && !form.GrantPEM)))
        "
      >
        {{
          readmit
            ? '签发新授权'
            : kind === 'reissue'
              ? '确认重新签发身份'
              : change
                ? '预览授权变更'
                : method === 'import'
                  ? '登记证书'
                  : identity
                    ? member
                      ? '确认续签身份'
                      : '签发身份'
                    : known
                      ? '确认签发授权'
                      : '签发并预览'
        }}
      </NButton>
    </div>
  </NForm>
</template>
