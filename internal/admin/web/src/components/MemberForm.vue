<script setup lang="ts">
import { computed, ref, reactive, watch } from 'vue'
import { NInput, NButton, NSelect, NForm, NFormItem, NCollapse, NCollapseItem } from 'naive-ui'
import CredentialFile from './CredentialFile.vue'
import DeploymentFields from './DeploymentFields.vue'
import ExpiryField from './ExpiryField.vue'
import NetworkList from './NetworkList.vue'
import { networkErrors } from '../network-fields'
import { nameIssue } from '../forms'
import type { Member, Issuer, MemberInput } from '../api'
const props = defineProps<{
  issuers: Issuer[]
  busy: boolean
  member?: Member
  kind: 'identity' | 'grant' | 'pair' | 'change' | 'reissue' | 'readmit'
  initialIssuer?: string
}>()
const emit = defineEmits<{ submit: [data: MemberInput]; cancel: [] }>()
const known = props.member,
  identity = props.kind === 'identity' || props.kind === 'reissue',
  readmit = props.kind === 'readmit',
  savedCSR = known?.HasCSR && props.kind !== 'reissue',
  grant = props.kind === 'grant' || props.kind === 'change' || readmit,
  change = props.kind === 'change'
const limits = (!known && props.kind === 'pair') || (grant && (!known?.Grant || change || readmit))
const method = ref(savedCSR ? 'saved' : 'csr'),
  expiry = ref<string | null>(),
  deploy = ref<InstanceType<typeof DeploymentFields>>()
const form = reactive({
  Name: readmit || change ? known?.Grant?.SignedName || '' : known?.Name || '',
  Issuer: !readmit && known?.Grant ? known.Issuer : props.initialIssuer || 'cluster',
  IPv4: readmit ? '' : known?.Addresses.ipv4 || '',
  IPv6: readmit ? '' : known?.Addresses.ipv6 || '',
  routes: readmit ? [] : [...(known?.Routes || [])],
  vips: readmit ? [] : [...(known?.VIPs || [])],
  CSR: '',
  Fingerprint: '',
  NodePEM: '',
  GrantPEM: ''
})
const issuer = computed(() => (identity ? 'root' : form.Issuer))
const external = computed(
  () =>
    !props.issuers.find((c) => c.ID === issuer.value)?.CanIssue ||
    (props.kind === 'pair' && !props.issuers.find((c) => c.ID === 'root')?.CanIssue)
)
watch(
  external,
  (v) => {
    method.value = v ? 'import' : savedCSR ? 'saved' : 'csr'
  },
  { immediate: true }
)
const methods = computed(() =>
  external.value
    ? [{ value: 'import', label: '导入签发结果' }]
    : [
        ...(savedCSR ? [{ value: 'saved', label: '使用已登记 CSR' }] : []),
        { value: 'csr', label: '使用终端 CSR' },
        ...(!known && props.kind === 'pair' ? [{ value: 'generate', label: '生成首次部署私钥' }] : []),
        { value: 'import', label: '导入签发结果' }
      ]
)
const signer = computed(() => props.issuers.find((i) => i.ID === form.Issuer))
const cluster = computed(() => props.issuers.find((i) => i.ID === 'cluster'))
const editLimits = computed(() => limits && (method.value !== 'import' || change))
const errors = computed(() => ({
  name: !known || change || readmit ? nameIssue(form.Name) : '',
  fingerprint:
    method.value === 'csr' && form.Fingerprint && !/^[a-f0-9]{64}$/i.test(form.Fingerprint.trim())
      ? '指纹需要 64 个十六进制字符。'
      : '',
  IPv4:
    editLimits.value && form.IPv4
      ? networkErrors([form.IPv4], 'address', {
          family: 'ipv4',
          within: signer.value?.Prefixes || [],
          reserved: cluster.value?.Pools || []
        })[0]
      : '',
  IPv6:
    editLimits.value && form.IPv6
      ? networkErrors([form.IPv6], 'address', {
          family: 'ipv6',
          within: signer.value?.Prefixes || [],
          reserved: cluster.value?.Pools || []
        })[0]
      : '',
  routes: editLimits.value ? networkErrors(form.routes, 'prefix', { within: signer.value?.Routes || [] }) : [],
  vips: editLimits.value ? networkErrors(form.vips, 'address', { within: signer.value?.Pools || [] }) : []
}))
const invalid = computed(() => Object.values(errors.value).flat().some(Boolean) || deploy.value?.invalid)
function submit() {
  if (invalid.value) return
  const data: MemberInput = {
    Name: form.Name,
    Issuer: form.Issuer,
    IdentityOnly: identity,
    Generate: method.value === 'generate',
    not_after: method.value === 'import' ? undefined : expiry.value || undefined,
    ...deploy.value?.values()
  }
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
  emit('submit', data)
}
</script>
<template>
  <NForm class="card form" @submit.prevent="submit">
    <div class="card-title">
      <h2>
        {{
          readmit
            ? '重新授权加入集群'
            : kind === 'reissue'
              ? '重新核验并签发身份'
              : change
                ? '修改授权'
                : kind === 'pair'
                  ? '签发部署凭据'
                  : kind === 'identity'
                    ? '节点身份'
                    : '集群授权'
        }}
      </h2>
      <NButton text @click="$emit('cancel')">关闭</NButton>
    </div>
    <div class="grid">
      <NFormItem
        v-if="!member || limits"
        label="证书名称"
        :feedback="errors.name"
        :validation-status="errors.name ? 'error' : undefined"
        :show-feedback="!!errors.name"
      >
        <NInput v-model:value="form.Name" :input-props="{ required: true }" placeholder="edge-01" />
      </NFormItem>
      <label v-if="limits">
        授权签发者
        <NSelect
          v-model:value="form.Issuer"
          :options="
            issuers
              .filter((i) => i.ID !== 'root' && !i.Archived && !i.Issue)
              .map((i) => ({ value: i.ID, label: i.Name }))
          "
        />
      </label>
    </div>
    <p v-if="readmit">核对此次授权的签发者、地址和权限。原授权保留在签发历史中。</p>
    <p v-if="kind === 'reissue'">核验申请人和同钥 CSR 的指纹，或导入普通根新签发的同钥身份。</p>
    <label>
      凭据来源
      <NSelect aria-label="凭据来源" v-model:value="method" :options="methods" />
    </label>
    <template v-if="method === 'csr'">
      <CredentialFile label="签名请求 · PEM" v-model="form.CSR" />
      <NFormItem
        label="已核对的 SPKI SHA-256"
        :feedback="errors.fingerprint"
        :show-feedback="!!errors.fingerprint"
        :validation-status="errors.fingerprint ? 'error' : undefined"
      >
        <NInput v-model:value="form.Fingerprint" :input-props="{ required: true, pattern: '[0-9a-fA-F]{64}' }" />
      </NFormItem>
    </template>
    <template v-if="method === 'import'">
      <CredentialFile v-if="!grant" label="节点身份证书 · PEM" v-model="form.NodePEM" />
      <CredentialFile v-if="!identity" label="集群授权 · PEM" v-model="form.GrantPEM" />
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
          <NInput v-model:value="form[family]" :input-props="{ 'aria-label': family }" placeholder="自动分配" />
        </NFormItem>
      </div>
      <NetworkList label="证书允许网段" placeholder="192.0.2.0/24" v-model="form.routes" :errors="errors.routes" />
      <NetworkList label="证书允许任播地址" placeholder="192.0.2.80" v-model="form.vips" :errors="errors.vips" />
    </div>
    <NCollapse v-if="kind === 'pair' || readmit" display-directive="show">
      <NCollapseItem name="deployment">
        <template #header>
          部署设置
          <span v-if="deploy?.invalid" class="form-issue">有待修正的字段</span>
        </template>
        <DeploymentFields
          ref="deploy"
          :exporting="kind === 'pair'"
          :issuers="issuers"
          :issuer="form.Issuer"
          :primary-addresses="editLimits ? [form.IPv4, form.IPv6] : []"
          :routes="editLimits ? form.routes : undefined"
          :vips="editLimits ? form.vips : undefined"
        />
      </NCollapseItem>
    </NCollapse>
    <ExpiryField
      v-if="method !== 'import'"
      fallback="三个自然月，受签发链限制"
      :current="identity ? member?.Identity.Expires : !readmit ? member?.Grant?.Expires : undefined"
      :limit="issuers.find((i) => i.ID === issuer)?.Expires"
      @change="(v) => (expiry = v)"
    />
    <div class="form-footer">
      <NButton
        type="primary"
        attr-type="submit"
        :disabled="
          busy ||
          invalid ||
          (method === 'csr' && !form.CSR) ||
          (method === 'import' && ((!grant && !form.NodePEM) || (!identity && !form.GrantPEM))) ||
          (method !== 'import' && expiry === null)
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
