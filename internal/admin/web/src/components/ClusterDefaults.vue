<script setup lang="ts">
import { computed, ref } from 'vue'
import { NButton, NForm } from 'naive-ui'
import type { Issuer } from '../api'
import { request } from '../api'
import { act, busy, inventory, notice, sync } from '../workspace'
import { networkErrors } from '../network-fields'
import NetworkList from './NetworkList.vue'
const props = defineProps<{ ca: Issuer }>()
const peers = ref([...(props.ca.DefaultStaticPeers || [])])
const errors = computed(() =>
  networkErrors(peers.value, 'endpoint', { reserved: [...(props.ca.Prefixes || []), ...(props.ca.Pools || [])] })
)
function save() {
  if (errors.value.some(Boolean)) return
  void act(async () => {
    await request('cluster/' + props.ca.ID + '/defaults', { StaticPeers: peers.value.map((p) => p.trim()) }, 'PUT')
    await sync()
    peers.value = [...(inventory.value.Issuers.find((i) => i.ID === props.ca.ID)?.DefaultStaticPeers || [])]
    notice.value = '部署默认值已保存。'
  })
}
</script>
<template>
  <NForm class="form" @submit.prevent="save">
    <fieldset class="form" :disabled="ca.Archived || !!ca.Issue || ca.State === 'pending'">
      <NetworkList
        label="默认入网入口"
        placeholder="192.0.2.10:4242 或 [2001:db8::10]:4242"
        endpoint
        v-model="peers"
        :errors="errors"
      />
    </fieldset>
    <div class="form-footer">
      <NButton
        type="primary"
        attr-type="submit"
        :disabled="busy || ca.Archived || !!ca.Issue || ca.State === 'pending' || errors.some(Boolean)"
      >
        保存部署默认值
      </NButton>
    </div>
  </NForm>
</template>
