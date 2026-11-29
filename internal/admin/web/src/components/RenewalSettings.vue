<script setup lang="ts">
import { computed, ref } from 'vue'
import { NButton, NDatePicker, NForm, NFormItem, NInput, NSpace, NSwitch, NTag } from 'naive-ui'
import { unlockIssuer, type Issuer, type Member } from '../api'
import { act, busy, inventory, sync, update } from '../workspace'

const props = defineProps<{ ca?: Issuer; member?: Member; role: 'identity' | 'grant' }>()
const issuer = computed(
  () =>
    props.ca ||
    inventory.value.Issuers.find((i) => i.ID === (props.role === 'identity' ? 'root' : props.member?.Issuer))
)
const permission = computed(() =>
  props.role === 'identity' ? props.member?.IdentityRenewal : props.member?.GrantRenewal
)
const url = ref(props.ca?.RenewalURL || '')
const enabled = ref(permission.value?.Enabled || false)
const until = ref<number | null>(permission.value?.Until ? Date.parse(permission.value.Until) : null)
const untilError = computed(() => enabled.value && until.value !== null && until.value <= Date.now())
const canEnable = computed(() => {
  const m = props.member
  if (!m || m.Identity.Archived || m.Identity.State === 'pending') return false
  const leaf = props.role === 'identity' ? m.Identity : m.Grant
  return leaf && !leaf.Archived && !leaf.Issue && ['active', 'expiring'].includes(leaf.State)
})
const urlError = computed(() => {
  const raw = url.value.trim()
  if (!raw) return ''
  if (/^https:\/\/[^/?#@\\\s]+(?:\/[^?#]*)?$/i.test(raw) && URL.canParse(raw)) return ''
  return '请填写 HTTPS 服务地址，可包含反向代理路径。'
})
const stateLabels = { ready: '可签发', locked: '私钥待解锁', external: '外部签发' }
function unlock() {
  const id = issuer.value?.ID
  if (!id) return
  void act(async () => {
    await unlockIssuer(id)
    await sync()
  })
}
function save() {
  if (urlError.value || untilError.value) return
  if (props.ca) return update('issuers/' + props.ca.ID + '/renewal', { URL: url.value.trim() })
  if (props.member)
    return update(
      'members/' + props.member.Peer + '/renewal/' + props.role,
      {
        Enabled: enabled.value,
        Until: enabled.value && until.value !== null ? new Date(until.value).toISOString() : null
      },
      '续约设置已保存。'
    )
}
</script>
<template>
  <NForm class="form" :show-feedback="false" @submit.prevent="save">
    <NFormItem v-if="issuer" label="签发者">
      <NSpace align="center">
        <strong>{{ issuer.Name }}</strong>
        <NTag size="small">{{ stateLabels[issuer.KeyState] }}</NTag>
        <NButton v-if="issuer.KeyState === 'locked'" size="small" :disabled="busy" @click="unlock">解锁私钥</NButton>
      </NSpace>
    </NFormItem>
    <NFormItem
      v-if="ca"
      label="续约服务地址"
      :feedback="urlError"
      :show-feedback="!!urlError"
      :validation-status="urlError ? 'error' : undefined"
    >
      <NInput
        v-model:value="url"
        :input-props="{ 'aria-label': '续约服务地址' }"
        placeholder="https://issuer.example.org/nebula"
        clearable
      />
    </NFormItem>
    <template v-else-if="member">
      <NFormItem label="允许自动续约" label-placement="left">
        <NSwitch
          v-model:value="enabled"
          aria-label="允许自动续约"
          :disabled="busy || (!canEnable && !permission?.Enabled)"
        />
      </NFormItem>
      <NFormItem
        v-if="enabled"
        label="新证书最晚到期时间"
        :show-feedback="untilError"
        :validation-status="untilError ? 'error' : undefined"
        feedback="请选择未来的日期和时间。"
      >
        <NDatePicker
          class="deadline"
          v-model:value="until"
          type="datetime"
          placeholder="由签发链有效期决定"
          clearable
        />
      </NFormItem>
      <p v-if="enabled && !issuer?.RenewalURL">在签发者的“在线续约”中填写服务地址，即可随部署包下发。</p>
    </template>
    <div class="form-footer">
      <NButton type="primary" attr-type="submit" :disabled="busy || !!urlError || untilError">保存续约设置</NButton>
    </div>
  </NForm>
</template>
<style scoped>
.deadline {
  inline-size: min(100%, 24rem);
}
</style>
