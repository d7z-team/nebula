<script setup lang="ts">
import { NButton, NCheckbox, NForm, NFormItem, NInput, NRadioButton, NRadioGroup, NSelect, NTag } from 'naive-ui'
import { computed, reactive, ref, watch } from 'vue'
import ExpiryField from './ExpiryField.vue'
import CredentialFile from './CredentialFile.vue'
import { nameIssue, options } from '../forms'
import NetworkList from './NetworkList.vue'
import { networkErrors } from '../network-fields'

import type { Issuer, IssuerInput } from '../api'
const props = defineProps<{ issuers: Issuer[]; busy: boolean }>()
const emit = defineEmits<{ submit: [data: IssuerInput]; cancel: [] }>()
const role = computed(() =>
  !props.issuers.some((i) => i.ID === 'root')
    ? 'root'
    : !props.issuers.some((i) => i.ID === 'cluster')
      ? 'cluster'
      : 'site'
)
const importing = ref(false),
  expiry = ref<string | null>()
const form = reactive({
  ID: '',
  Parent: 'cluster',
  Network: '',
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
const parent = computed(() => props.issuers.find((c) => c.ID === (role.value === 'cluster' ? 'root' : form.Parent)))
watch(
  parent,
  (p) => {
    if (p && !p.CanIssue) importing.value = true
  },
  { immediate: true }
)
watch(
  [role, () => parent.value?.ID],
  () => {
    form.routes = role.value === 'cluster' ? ['0.0.0.0/0', '::/0'] : [...(parent.value?.Routes || [])]
  },
  { immediate: true }
)
watch(role, () => {
  form.ID = ''
  form.Certificate = ''
  form.Key = ''
  form.CRL = ''
})
const hasKey = computed(() => !importing.value || !!form.Key)
const encryptedImport = computed(() => importing.value && form.Key.includes('-----BEGIN ENCRYPTED PRIVATE KEY-----'))
watch([importing, role, () => form.Key], () => {
  form.password = form.confirm = ''
})
const errors = computed(() => {
  const site = role.value === 'site',
    cluster = role.value === 'cluster'
  const scope = !importing.value && role.value !== 'root'
  return {
    password:
      hasKey.value && !encryptedImport.value && form.password && form.confirm && form.password !== form.confirm
        ? '两次输入的口令不同。'
        : '',
    id:
      site && form.ID
        ? nameIssue(form.ID) ||
          (['.', '..'].includes(form.ID) || props.issuers.some((i) => i.ID === form.ID) ? '此标识已使用或不可用。' : '')
        : '',
    name: scope && cluster ? nameIssue(form.Network) : '',
    IPv4: scope && cluster && form.IPv4 ? networkErrors([form.IPv4], 'prefix', { family: 'ipv4' })[0] : '',
    IPv6: scope && cluster && form.IPv6 ? networkErrors([form.IPv6], 'prefix', { family: 'ipv6' })[0] : '',
    prefixes: scope && site ? networkErrors(form.prefixes, 'prefix', { within: parent.value?.Prefixes || [] }) : [],
    families:
      scope && site && ![true, false].every((v6) => form.prefixes.some((p) => p.includes(':') === v6 && p.trim()))
        ? '站点需要同时委派 IPv4 和 IPv6 网段。'
        : '',
    routes: scope
      ? networkErrors(form.routes, 'prefix', { within: site ? parent.value?.Routes || [] : undefined })
      : [],
    pools: scope ? networkErrors(form.pools, 'prefix', { within: site ? parent.value?.Pools || [] : undefined }) : []
  }
})
const invalid = computed(() => Object.values(errors.value).flat().some(Boolean))
function submit() {
  if (invalid.value) return
  const id = role.value === 'site' ? form.ID.trim() : role.value
  const parent = role.value === 'site' ? form.Parent : role.value === 'cluster' ? 'root' : ''
  const data: IssuerInput = {
    ID: id,
    Parent: parent,
    Password: hasKey.value && form.password ? form.password : undefined,
    not_after: importing.value ? undefined : (expiry.value ?? undefined)
  }
  if (importing.value)
    Object.assign(data, {
      Certificate: form.Certificate,
      Key: form.Key,
      CRL: form.CRL,
      FirstCRL: form.FirstCRL,
      Fingerprint: form.Fingerprint.trim()
    })
  else if (role.value !== 'root')
    Object.assign(data, {
      Network: form.Network.trim(),
      Prefixes: (role.value === 'cluster' ? [form.IPv4, form.IPv6] : form.prefixes).map((p) => p.trim()),
      Routes: form.routes.map((r) => r.trim()),
      Pools: form.pools.map((p) => p.trim())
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
        <NTag size="small">{{ { root: '根 CA', cluster: '集群 CA', site: '站点 CA' }[role] }}</NTag>
      </div>
      <div v-if="role === 'site'" class="grid">
        <NFormItem
          label="站点标识"
          :feedback="errors.id"
          :show-feedback="!!errors.id"
          :validation-status="errors.id ? 'error' : undefined"
        >
          <NInput v-model:value="form.ID" :input-props="{ required: true }" placeholder="beijing" />
        </NFormItem>
        <label>
          上级签发者
          <NSelect
            v-model:value="form.Parent"
            :options="options(issuers.filter((i) => i.ID !== 'root' && !i.Archived && !i.Issue).map((i) => i.ID))"
          />
        </label>
      </div>
      <template v-if="importing">
        <p>持有签发私钥时可在本机签发；公共 CA 使用外部签名的完整 CRL。</p>
        <CredentialFile label="CA 证书 · PEM" v-model="form.Certificate" />
        <CredentialFile label="CA 私钥（可选）· PKCS#8 PEM" v-model="form.Key" />
        <CredentialFile label="最近完整 CRL · DER 或 PEM" v-model="form.CRL" crl />
        <label v-if="role === 'root' && !form.Key">
          独立核对的根证书 DER SHA-256
          <NInput v-model:value="form.Fingerprint" />
        </label>
        <NCheckbox v-if="form.Key" v-model:checked="form.FirstCRL">该签发者从未发布过 CRL</NCheckbox>
      </template>
      <template v-else-if="role !== 'root'">
        <template v-if="role === 'cluster'">
          <NFormItem
            label="集群名称"
            :feedback="errors.name"
            :show-feedback="!!errors.name"
            :validation-status="errors.name ? 'error' : undefined"
          >
            <NInput :input-props="{ required: true }" v-model:value="form.Network" placeholder="production" />
          </NFormItem>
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
          label="可委派的路由网段"
          placeholder="192.0.2.0/24"
          v-model="form.routes"
          :errors="errors.routes"
        />
        <NetworkList label="任播地址池" placeholder="198.51.100.0/24" v-model="form.pools" :errors="errors.pools" />
      </template>
      <p v-else>根 CA 签发节点身份证书和集群 CA。工作目录保存签发私钥，请备份到安全位置。</p>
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
        :limit="
          (role !== 'root' && issuers.find((i) => i.ID === (role === 'cluster' ? 'root' : form.Parent))?.Expires) ||
          undefined
        "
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
          (!importing && expiry === null) ||
          (importing &&
            (!form.Certificate ||
              (!form.Key && role === 'root' && !/^[a-f0-9]{64}$/i.test(form.Fingerprint)) ||
              (!form.CRL && !(form.Key && form.FirstCRL))))
        "
        attr-type="submit"
      >
        {{ importing ? '导入签发者' : '创建签发者' }}
      </NButton>
    </div>
  </NForm>
</template>
