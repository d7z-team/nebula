<script setup lang="ts">
import { computed, ref } from 'vue'
import { NButton } from 'naive-ui'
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
const affected = computed(() => inventory.value.Members.filter((m) => m.Grant && !m.Grant.Archived).length)
function save() {
  if (errors.value.some(Boolean)) return
  void act(async () => {
    await request('cluster/defaults', { StaticPeers: peers.value.map((p) => p.trim()) }, 'PUT')
    await sync()
    peers.value = [...(inventory.value.Issuers.find((i) => i.ID === 'cluster')?.DefaultStaticPeers || [])]
    notice.value = '默认入口已保存。重新导出并安装配置后，重启节点生效。'
  })
}
</script>
<template>
  <form class="form" @submit.prevent="save">
    <fieldset :disabled="ca.Archived || !!ca.Issue || ca.State === 'pending'">
      <NetworkList
        label="默认入网入口"
        placeholder="192.0.2.10:4242 或 [2001:db8::10]:4242"
        endpoint
        v-model="peers"
        :errors="errors"
      />
    </fieldset>
    <p>默认入口会追加到每个节点的静态入口。当前有 {{ affected }} 个未归档部署。</p>
    <div class="form-footer">
      <NButton
        type="primary"
        attr-type="submit"
        :disabled="busy || ca.Archived || !!ca.Issue || ca.State === 'pending' || errors.some(Boolean)"
      >
        保存默认入口
      </NButton>
    </div>
  </form>
</template>
