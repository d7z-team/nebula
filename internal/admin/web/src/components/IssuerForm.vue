<script setup lang="ts">
import { NButton, NCheckbox, NForm, NFormItem, NInput, NRadioButton, NRadioGroup, NSelect, NTag } from 'naive-ui'
import { computed, ref, watch } from 'vue'
import ExpiryField from './ExpiryField.vue'
import CredentialFile from './CredentialFile.vue'
import { fingerprintIssue, nameIssue } from '../forms'
import NetworkList from './NetworkList.vue'
import { certificateURLIssue, networkErrors } from '../network-fields'

import type { Issuer, IssuerInput } from '../api'
const props = defineProps<{ issuers: Issuer[]; busy: boolean; initialParent?: Issuer }>()
const emit = defineEmits<{ submit: [data: IssuerInput]; cancel: [] }>()
const initialParent = props.initialParent
const role = ref<'root' | 'cluster' | 'site' | 'identity-ca'>(props.issuers.length ? 'cluster' : 'root')
if (initialParent && initialParent.Role !== 'root')
  role.value = initialParent.Role === 'identity-ca' ? 'identity-ca' : 'site'
const idLabel = computed(
  () => ({ root: '根 CA 标识', cluster: '集群标识', site: '站点标识', 'identity-ca': '身份 CA 标识' })[role.value]
)
const selectParent = computed(() => role.value === 'site' || role.value === 'identity-ca')
const parentOptions = computed(() =>
  props.issuers
    .filter(
      (i) =>
        (role.value === 'identity-ca'
          ? ['root', 'identity-ca'].includes(i.Role)
          : ['site', 'cluster'].includes(i.Role)) &&
        !i.Archived &&
        !i.Issue
    )
    .map((i) => ({ value: i.ID, label: i.Name, disabled: i.Limits?.RemainingCADepth === 0 }))
)
const importing = ref(false),
  expiry = ref<string | null>()
const form = ref({
  ID: '',
  DistributionPoints: [] as string[],
  Parent: '',
  depth: '0',
  IPv4: '',
  IPv6: '',
  prefixes: [] as string[],
  routes: [] as string[],
  pools: [] as string[],
  Certificate: '',
  Key: '',
  password: '',
  confirm: '',
  Fingerprint: '',
  CRL: '',
  FirstCRL: false
})
const parent = computed(() =>
  props.issuers.find((c) => c.ID === (role.value === 'cluster' ? 'root' : form.value.Parent))
)
watch(
  parent,
  (p) => {
    importing.value = !!p && !p.CanIssue
  },
  { immediate: true }
)
watch(
  [role, () => parent.value?.ID],
  () => {
    form.value.routes = role.value === 'cluster' ? ['0.0.0.0/0', '::/0'] : [...(parent.value?.Routes || [])]
  },
  { immediate: true }
)
watch(
  role,
  () => {
    const options = parentOptions.value
    const available = options.filter((p) => !p.disabled)
    const selected = options.find((p) => p.value === initialParent?.ID)
    const fallback = role.value === 'identity-ca' ? 'root' : available.length === 1 ? available[0].value : ''
    form.value.Parent = selectParent.value ? selected?.value || fallback : ''
    form.value.depth = '0'
    form.value.ID = ''
    form.value.Certificate = ''
    form.value.Key = ''
    form.value.CRL = ''
  },
  { immediate: true }
)
const hasKey = computed(() => !importing.value || !!form.value.Key)
const encryptedImport = computed(
  () => importing.value && form.value.Key.includes('-----BEGIN ENCRYPTED PRIVATE KEY-----')
)
watch([importing, role, () => form.value.Key], () => {
  form.value.password = form.value.confirm = ''
})
const errors = computed(() => {
  const site = role.value === 'site',
    cluster = role.value === 'cluster'
  const scope = !importing.value && (site || cluster)
  const remaining = parent.value?.Limits?.RemainingCADepth
  let depthIssue = ''
  if (role.value === 'identity-ca' && !importing.value) {
    const depth = Number(form.value.depth)
    if (!/^\d+$/.test(form.value.depth) || !Number.isSafeInteger(depth)) depthIssue = '请输入非负整数。'
    else if (remaining !== undefined && remaining > 0 && depth >= remaining)
      depthIssue = '最多可再委派 ' + (remaining - 1) + ' 层。'
  }
  return {
    parent:
      role.value !== 'root' && !parent.value
        ? '请选择上级签发者。'
        : remaining === 0
          ? '此上级的 CA 委派层数已用尽。'
          : '',
    depth: depthIssue,
    distributionPoints: form.value.DistributionPoints.map((url) => certificateURLIssue(url, true)),
    password:
      hasKey.value &&
      !encryptedImport.value &&
      form.value.password &&
      form.value.confirm &&
      form.value.password !== form.value.confirm
        ? '两次输入的口令不同。'
        : '',
    fingerprint:
      importing.value && role.value === 'root' && !form.value.Key ? fingerprintIssue(form.value.Fingerprint) : '',
    id:
      role.value !== 'root' && form.value.ID
        ? nameIssue(form.value.ID) ||
          (['.', '..'].includes(form.value.ID) || props.issuers.some((i) => i.ID === form.value.ID)
            ? '此标识已使用或不可用。'
            : '')
        : '',
    IPv4: scope && cluster && form.value.IPv4 ? networkErrors([form.value.IPv4], 'prefix', { family: 'ipv4' })[0] : '',
    IPv6: scope && cluster && form.value.IPv6 ? networkErrors([form.value.IPv6], 'prefix', { family: 'ipv6' })[0] : '',
    prefixes:
      scope && site ? networkErrors(form.value.prefixes, 'prefix', { within: parent.value?.Prefixes || [] }) : [],
    families:
      scope && site && ![true, false].every((v6) => form.value.prefixes.some((p) => p.includes(':') === v6 && p.trim()))
        ? '请同时填写站点的 IPv4 和 IPv6 网段。'
        : '',
    routes: scope
      ? networkErrors(form.value.routes, 'prefix', { within: site ? parent.value?.Routes || [] : undefined })
      : [],
    pools: scope
      ? networkErrors(form.value.pools, 'prefix', { within: site ? parent.value?.Pools || [] : undefined })
      : []
  }
})
const invalid = computed(
  () => Object.values(errors.value).flat().some(Boolean) || (!importing.value && expiry.value === null)
)
function submit() {
  if (invalid.value) return
  const id = role.value === 'root' ? 'root' : form.value.ID.trim()
  const data: IssuerInput = {
    ID: id,
    IdentityCA: role.value === 'identity-ca',
    MaxPathLen: role.value === 'identity-ca' && !importing.value ? Number(form.value.depth) : undefined,
    DistributionPoints: form.value.DistributionPoints.map((v) => v.trim()).filter(Boolean),
    Parent: parent.value?.ID || '',
    Password: hasKey.value && form.value.password ? form.value.password : undefined,
    not_after: importing.value ? undefined : (expiry.value ?? undefined)
  }
  if (importing.value)
    Object.assign(data, {
      Certificate: form.value.Certificate,
      Key: form.value.Key,
      CRL: form.value.CRL,
      FirstCRL: form.value.FirstCRL,
      Fingerprint: form.value.Fingerprint.trim()
    })
  else if (['site', 'cluster'].includes(role.value))
    Object.assign(data, {
      Network: role.value === 'cluster' ? id : undefined,
      Prefixes: (role.value === 'cluster' ? [form.value.IPv4, form.value.IPv6] : form.value.prefixes).map((p) =>
        p.trim()
      ),
      Routes: form.value.routes.map((r) => r.trim()),
      Pools: form.value.pools.map((p) => p.trim())
    })
  emit('submit', data)
}
</script>
<template>
  <NForm class="editor-form" :disabled="busy" @submit.prevent="submit">
    <div class="editor-fields form">
      <div class="section-heading">
        <NRadioGroup
          aria-label="签发者来源"
          :value="importing ? 'import' : 'generate'"
          @update:value="(v) => (importing = v === 'import')"
        >
          <NRadioButton value="generate" :disabled="parent && !parent.CanIssue">创建</NRadioButton>
          <NRadioButton value="import">导入</NRadioButton>
        </NRadioGroup>
        <NTag v-if="role === 'root'" size="small">根 CA</NTag>
        <NRadioGroup v-else v-model:value="role" aria-label="签发者类型">
          <NRadioButton value="cluster">集群 CA</NRadioButton>
          <NRadioButton value="identity-ca">身份 CA</NRadioButton>
          <NRadioButton value="site" :disabled="!issuers.some((i) => i.Role === 'cluster' || i.Role === 'site')">
            站点 CA
          </NRadioButton>
        </NRadioGroup>
      </div>
      <div v-if="role !== 'root'" class="grid">
        <NFormItem
          :label="idLabel"
          :feedback="errors.id"
          :show-feedback="!!errors.id"
          :validation-status="errors.id ? 'error' : undefined"
        >
          <NInput
            v-model:value="form.ID"
            :input-props="{
              required: true,
              'aria-label': idLabel
            }"
            placeholder="beijing"
          />
        </NFormItem>
        <NFormItem
          v-if="selectParent"
          label="上级签发者"
          :feedback="errors.parent"
          :show-feedback="!!errors.parent"
          :validation-status="errors.parent ? 'error' : undefined"
        >
          <NSelect
            aria-label="上级签发者"
            v-model:value="form.Parent"
            placeholder="选择上级签发者"
            :options="parentOptions"
          />
        </NFormItem>
      </div>
      <NFormItem
        v-if="role === 'identity-ca' && !importing"
        label="可再委派的 CA 层数"
        :feedback="errors.depth || '0 表示只签发节点证书。'"
        :validation-status="errors.depth ? 'error' : undefined"
      >
        <NInput
          v-model:value="form.depth"
          :input-props="{ 'aria-label': '可再委派的 CA 层数', inputmode: 'numeric' }"
        />
      </NFormItem>
      <NetworkList
        label="本 CA 的 CRL 发布地址（可选）"
        placeholder="http://10.13.0.10:8080/issuer.crl 或 https://pki.example.org/issuer.crl"
        v-model="form.DistributionPoints"
        :errors="errors.distributionPoints"
      />
      <template v-if="importing">
        <CredentialFile label="CA 证书（PEM）" v-model="form.Certificate" />
        <CredentialFile label="CA 私钥（可选，PKCS#8 PEM）" v-model="form.Key" />
        <CredentialFile label="最新的完整吊销清单（DER 或 PEM）" v-model="form.CRL" crl />
        <NFormItem
          v-if="role === 'root' && !form.Key"
          label="已核对的根证书指纹（SHA-256）"
          :feedback="errors.fingerprint || '从可信来源核对根证书指纹后填写。'"
          :validation-status="errors.fingerprint ? 'error' : undefined"
        >
          <NInput
            v-model:value="form.Fingerprint"
            placeholder="64 个十六进制字符"
            :input-props="{ 'aria-label': '已核对的根证书指纹（SHA-256）', spellcheck: false }"
          />
        </NFormItem>
        <NCheckbox v-if="form.Key" v-model:checked="form.FirstCRL">该 CA 从未签发过吊销清单</NCheckbox>
      </template>
      <template v-else-if="role === 'cluster' || role === 'site'">
        <template v-if="role === 'cluster'">
          <div class="grid">
            <NFormItem
              v-for="f in ['IPv4', 'IPv6'] as const"
              :key="f"
              :label="'成员 ' + f + ' 网段'"
              :feedback="errors[f]"
              :validation-status="errors[f] ? 'error' : undefined"
              :show-feedback="!!errors[f]"
            >
              <NInput
                v-model:value="form[f]"
                :placeholder="f === 'IPv4' ? '10.13.0.0/24' : 'fd13::/64'"
                :input-props="{ required: true, 'aria-label': '成员 ' + f + ' 网段' }"
              />
            </NFormItem>
          </div>
        </template>
        <template v-else>
          <NetworkList
            label="成员网段"
            placeholder="10.13.0.0/26 或 fd13::/80"
            v-model="form.prefixes"
            :errors="errors.prefixes"
          />
          <small v-if="errors.families">{{ errors.families }}</small>
        </template>
        <NetworkList
          label="可授权的下游网段"
          placeholder="192.0.2.0/24"
          v-model="form.routes"
          :errors="errors.routes"
        />
        <NetworkList label="任播地址池" placeholder="198.51.100.0/24" v-model="form.pools" :errors="errors.pools" />
      </template>
      <div v-if="hasKey" class="grid">
        <NFormItem :label="encryptedImport ? '私钥口令' : '私钥口令（可选）'" :show-feedback="false">
          <NInput
            type="password"
            v-model:value="form.password"
            :input-props="{
              'aria-label': '私钥口令',
              required: encryptedImport,
              autocomplete: encryptedImport ? 'current-password' : 'new-password'
            }"
          />
        </NFormItem>
        <NFormItem
          v-if="form.password && !encryptedImport"
          label="确认私钥口令"
          :feedback="errors.password"
          :show-feedback="!!errors.password"
          :validation-status="errors.password ? 'error' : undefined"
        >
          <NInput
            type="password"
            v-model:value="form.confirm"
            :input-props="{ 'aria-label': '确认私钥口令', required: true, autocomplete: 'new-password' }"
          />
        </NFormItem>
      </div>
      <ExpiryField
        v-if="!importing"
        :fallback="role === 'root' ? '十年' : '上级到期日'"
        :limit="parent?.Limits?.Expires"
        @change="(v) => (expiry = v)"
      />
    </div>
    <div class="form-footer">
      <NButton :disabled="busy" @click="$emit('cancel')">取消</NButton>
      <NButton
        type="primary"
        :disabled="
          busy ||
          invalid ||
          (importing &&
            (!form.Certificate ||
              (!form.Key && role === 'root' && !form.Fingerprint.trim()) ||
              (!form.CRL && !(form.Key && form.FirstCRL))))
        "
        attr-type="submit"
      >
        {{ importing ? '导入签发者' : '创建签发者' }}
      </NButton>
    </div>
  </NForm>
</template>
