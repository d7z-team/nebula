<script setup lang="ts">
import { computed, reactive, ref } from 'vue'
import { NButton, NCheckbox, NDynamicInput, NFormItem, NInput, NInputNumber, NSelect } from 'naive-ui'
import { Minus, Plus } from '@lucide/vue'
import ForwardList from './ForwardList.vue'
import ImportRouteFields from './ImportRouteFields.vue'
import ValueList from './ValueList.vue'
import NetworkList from './NetworkList.vue'
import { issuerChain, options } from '../forms'
import { networkErrors, socketIP } from '../network-fields'
import type { Deployment, Issuer, MemberSummary } from '../api'

const props = defineProps<{
  exporting?: boolean
  archivedPeers?: string[]
  initial?: Deployment
  coverage?: string[] | null
  issuers: Issuer[]
  members: MemberSummary[]
  issuer: string
  primaryAddresses: string[]
  routes?: string[]
  vips?: string[]
}>()
const initial = props.initial
const form = reactive({
  mode: initial?.Interface.Mode || 'netstack',
  mtu: String(initial?.Interface.MTU || ''),
  device: initial?.Interface.Name || '',
  table: String(initial?.Interface.RouteTable || ''),
  peers: [...(initial?.StaticPeers || [])],
  maxCircuits: initial?.MaxCircuits || null,
  circuitsPerNeighbor: initial?.CircuitsPerNeighbor || null,
  rate: String(initial?.BytesPerSecond || ''),
  relay: initial?.Relay || false,
  management: initial?.Management || false,
  accept: (initial?.Routes.Accept || []).map((r) => ({ ...r })),
  routes: [...(initial?.Routes.Advertise || [])],
  vips: [...(initial?.AnycastIPs || [])],
  broadcast: initial?.Broadcast || false,
  multicast: initial?.Multicast.Enabled || false,
  groups: [...(initial?.Multicast.Groups || [])],
  extra: [...(props.coverage || [])]
})
const ip = computed(() => form.mode !== 'none'),
  tun = computed(() => form.mode === 'tun')
const chain = computed(() => issuerChain(props.issuers, props.issuer))
const extraOptions = computed(() => props.issuers.filter((i) => !chain.value.includes(i)).map((i) => i.ID))
const extra = computed(() => form.extra.filter((id) => extraOptions.value.includes(id)))
const cluster = computed(() => props.issuers.find((i) => i.ID === 'cluster'))
const reserved = computed(() => [...(cluster.value?.Prefixes || []), ...(cluster.value?.Pools || [])])
const gateways = computed(() => {
  const self = props.primaryAddresses.map((ip) => socketIP(ip, false)?.address)
  return props.members.filter(
    (m) => m.AdvertisedRoutes?.length && !self.includes(m.Addresses.ipv4) && !self.includes(m.Addresses.ipv6)
  )
})
const destinations = computed(() => [...new Set(gateways.value.flatMap((g) => g.AdvertisedRoutes || []))].sort())
const meshForwards = ref<InstanceType<typeof ForwardList>>(),
  hostForwards = ref<InstanceType<typeof ForwardList>>()
const hasForwards = computed(() => !!(meshForwards.value?.rules.length || hostForwards.value?.rules.length))
const modes = computed(() => [
  { label: '用户态网络栈', value: 'netstack' },
  { label: '宿主提供的 VPN 接口', value: 'external', disabled: hasForwards.value },
  { label: 'Linux TUN', value: 'tun', disabled: hasForwards.value },
  { label: '仅传输', value: 'none', disabled: hasForwards.value }
])
function integerError(text: string, min: number, max: number) {
  if (!text || text === '0') return ''
  const n = Number(text)
  return /^\d+$/.test(text) && Number.isSafeInteger(n) && n >= min && n <= max
    ? ''
    : '请填写 ' + min + '–' + max + ' 的整数。'
}
const subscriptions = computed(() => [
  ...chain.value.filter((i) => i.URL),
  ...props.issuers.filter((i) => extra.value.includes(i.ID))
])
const errors = computed(() => ({
  subscriptions: subscriptions.value.flatMap((ca) => {
    if (!ca.URL && props.exporting) return [ca.ID + '：请为此补充订阅设置下载地址，或取消选择。']
    if (chain.value.includes(ca) && ca.Via === 'mesh') return [ca.ID + '：本机签发链需要宿主可达的下载地址。']
    return []
  }),
  peers: networkErrors(form.peers, 'endpoint', { reserved: reserved.value }),
  mode: !ip.value && subscriptions.value.some((i) => i.Via === 'mesh') ? '已订阅集群内的 CRL，需要启用 IP 接口。' : '',
  rate: integerError(form.rate, 0, Number.MAX_SAFE_INTEGER),
  mtu: ip.value ? integerError(form.mtu, 1280, 65535) : '',
  device:
    tun.value &&
    (new TextEncoder().encode(form.device).length > 15 ||
      /[\/:% \t\n\x00]/.test(form.device) ||
      ['.', '..'].includes(form.device))
      ? '接口名最多 15 字节，不能含空格或 / : %。'
      : '',
  table: tun.value
    ? integerError(form.table, 0, 4294967295) ||
      ([253, 255].includes(Number(form.table))
        ? '253 和 255 是保留路由表。'
        : [0, 254].includes(Number(form.table)) && form.accept.some((r) => r.prefix.trim().endsWith('/0'))
          ? '通过集群使用默认路由时，请指定独立路由表，例如 100。'
          : '')
    : '',
  accept: ip.value
    ? networkErrors(
        form.accept.map((r) => r.prefix),
        'prefix',
        { within: cluster.value?.Routes || [], reserved: reserved.value }
      )
    : [],
  gateways: ip.value
    ? form.accept.map(({ via }) => {
        if (via === undefined) return ''
        if (!via.trim()) return '请填写网关的集群主地址。'
        const invalid = networkErrors([via], 'address', {
          within: cluster.value?.Prefixes || [],
          reserved: cluster.value?.Pools || []
        })[0]
        if (invalid) return invalid
        return props.primaryAddresses.some((a) => socketIP(a, false)?.address === socketIP(via, false)?.address)
          ? '请选择其他节点的集群主地址。'
          : ''
      })
    : [],
  routes: ip.value ? networkErrors(form.routes, 'prefix', { within: props.routes }) : [],
  vips: ip.value
    ? networkErrors(form.vips, 'address', {
        within: props.vips?.map((v) => v.trim() + (v.includes(':') ? '/128' : '/32'))
      })
    : [],
  groups: ip.value && form.multicast ? networkErrors(form.groups, 'group') : []
}))
const invalid = computed(
  () => Object.values(errors.value).flat().some(Boolean) || meshForwards.value?.invalid || hostForwards.value?.invalid
)
function values() {
  const Settings: Deployment = {
    Interface: {
      Mode: form.mode,
      MTU: ip.value ? Number(form.mtu) : 0,
      Name: tun.value ? form.device : '',
      RouteTable: tun.value ? Number(form.table) : 0
    },
    StaticPeers: form.peers.map((p) => p.trim()),
    Relay: form.relay,
    Management: form.management,
    MaxCircuits: form.maxCircuits || 0,
    CircuitsPerNeighbor: form.circuitsPerNeighbor || 0,
    BytesPerSecond: Number(form.rate),
    Routes: {
      Advertise: ip.value ? form.routes.map((r) => r.trim()) : [],
      Accept: ip.value ? form.accept.map((r) => ({ prefix: r.prefix.trim(), via: r.via?.trim() })) : []
    },
    Forwards: { MeshToHost: meshForwards.value?.rules || [], HostToMesh: hostForwards.value?.rules || [] },
    AnycastIPs: ip.value ? form.vips.map((v) => v.trim()) : [],
    Broadcast: ip.value && form.broadcast,
    Multicast: {
      Enabled: ip.value && form.multicast,
      Groups: ip.value && form.multicast ? form.groups.map((g) => g.trim()) : []
    }
  }
  return { Settings, ExtraIssuers: extra.value }
}
defineExpose({ values, invalid })
</script>
<template>
  <div class="deployment-form">
    <section>
      <h3>连接与中继</h3>
      <NetworkList
        :inherited="cluster?.DefaultStaticPeers"
        :archived="archivedPeers"
        label="节点静态入口"
        placeholder="192.0.2.10:4242 或 [2001:db8::10]:4242"
        endpoint
        v-model="form.peers"
        :errors="errors.peers"
      />
      <NFormItem
        label="发送与中继的总速率（字节/秒）"
        :feedback="errors.rate"
        :validation-status="errors.rate ? 'error' : undefined"
        :show-feedback="!!errors.rate"
      >
        <NInput
          v-model:value="form.rate"
          placeholder="不限速"
          :input-props="{ 'aria-label': '总速率', inputmode: 'numeric' }"
        />
      </NFormItem>
      <div class="grid">
        <NFormItem label="总电路上限" :show-feedback="false">
          <NInputNumber
            :input-props="{ 'aria-label': '总电路上限' }"
            v-model:value="form.maxCircuits"
            :min="1"
            :max="Number.MAX_SAFE_INTEGER"
            :precision="0"
            placeholder="默认 512"
            clearable
          />
        </NFormItem>
        <NFormItem label="每邻居入站电路上限" :show-feedback="false">
          <NInputNumber
            :input-props="{ 'aria-label': '每邻居入站电路上限' }"
            v-model:value="form.circuitsPerNeighbor"
            :min="1"
            :max="Number.MAX_SAFE_INTEGER"
            :precision="0"
            :placeholder="'默认 ' + Math.ceil((form.maxCircuits || 512) / 2)"
            clearable
          />
        </NFormItem>
      </div>
      <NCheckbox v-model:checked="form.relay">允许为其他成员中继</NCheckbox>
    </section>
    <section>
      <h3>网络接口</h3>
      <div class="grid">
        <NFormItem
          label="接口模式"
          :feedback="errors.mode"
          :show-feedback="!!errors.mode"
          :validation-status="errors.mode ? 'error' : undefined"
        >
          <NSelect aria-label="接口模式" v-model:value="form.mode" :options="modes" />
        </NFormItem>
        <NFormItem
          v-if="ip"
          label="MTU（字节）"
          :show-feedback="!!errors.mtu"
          :feedback="errors.mtu"
          :validation-status="errors.mtu ? 'error' : undefined"
        >
          <NInput
            v-model:value="form.mtu"
            placeholder="默认 1300"
            :input-props="{ 'aria-label': 'MTU', inputmode: 'numeric' }"
          />
        </NFormItem>
        <NFormItem
          v-if="tun"
          label="TUN 接口名称"
          :show-feedback="!!errors.device"
          :feedback="errors.device"
          :validation-status="errors.device ? 'error' : undefined"
        >
          <NInput v-model:value="form.device" placeholder="nebula0" :input-props="{ 'aria-label': 'TUN 接口名称' }" />
        </NFormItem>
        <NFormItem
          v-if="tun"
          label="Linux 路由表"
          :show-feedback="!!errors.table"
          :feedback="errors.table"
          :validation-status="errors.table ? 'error' : undefined"
        >
          <NInput
            v-model:value="form.table"
            placeholder="主路由表"
            :input-props="{ 'aria-label': 'Linux 路由表', inputmode: 'numeric' }"
          />
        </NFormItem>
      </div>
      <small v-if="hasForwards">切换接口模式前，请先删除用户态端口映射。</small>
    </section>
    <section v-if="ip">
      <h3>路由与服务地址</h3>
      <div class="route-field">
        <NetworkList label="本机提供的网段" placeholder="192.0.2.0/24" v-model="form.routes" :errors="errors.routes" />
        <div v-if="routes !== undefined" class="scope-hint">
          <span>授权范围</span>
          <ValueList :values="routes" />
        </div>
      </div>
      <div class="route-field">
        <div class="field-label">远端路由</div>
        <NDynamicInput v-if="form.accept.length" v-model:value="form.accept">
          <template #default="{ value, index }">
            <ImportRouteFields
              v-model:prefix="value.prefix"
              v-model:via="value.via"
              :gateways="gateways"
              :destinations="destinations"
              :index="index"
              :prefix-error="errors.accept[index]"
              :via-error="errors.gateways[index]"
            />
          </template>
          <template #action="{ index, remove }">
            <NButton quaternary :aria-label="'删除远端路由 ' + (index + 1)" @click="remove(index)">
              <template #icon><Minus /></template>
            </NButton>
          </template>
        </NDynamicInput>
        <NButton class="add-route" secondary size="small" @click="form.accept.push({ prefix: '' })">
          <template #icon><Plus /></template>
          添加远端路由
        </NButton>
      </div>
      <NFormItem
        v-if="vips !== undefined"
        label="启用任播地址"
        :feedback="errors.vips.find(Boolean)"
        :validation-status="errors.vips.some(Boolean) ? 'error' : undefined"
        :show-feedback="errors.vips.some(Boolean)"
      >
        <NSelect
          multiple
          clearable
          filterable
          aria-label="启用任播地址"
          :placeholder="vips.length ? '选择已授权的地址' : '此授权没有任播地址'"
          :disabled="!vips.length && !form.vips.length"
          v-model:value="form.vips"
          :options="options(vips)"
        />
      </NFormItem>
      <NetworkList v-else label="启用任播地址" placeholder="192.0.2.80" v-model="form.vips" :errors="errors.vips" />
      <div class="actions">
        <NCheckbox v-model:checked="form.broadcast">IPv4 广播</NCheckbox>
        <NCheckbox v-model:checked="form.multicast">启用组播</NCheckbox>
      </div>
      <NetworkList
        v-if="form.multicast"
        label="订阅组播地址"
        placeholder="239.1.2.3 或 ff05::80"
        v-model="form.groups"
        :errors="errors.groups"
      />
    </section>
    <section v-show="form.mode === 'netstack'">
      <h3>用户态端口映射</h3>
      <ForwardList
        ref="meshForwards"
        mesh
        :initial="initial?.Forwards.MeshToHost"
        :primary-addresses="primaryAddresses"
        :vips="form.vips"
      />
      <ForwardList
        ref="hostForwards"
        :initial="initial?.Forwards.HostToMesh"
        :primary-addresses="primaryAddresses"
        :vips="form.vips"
      />
    </section>
    <section>
      <h3>本机管理与吊销名单</h3>
      <p v-for="issue in errors.subscriptions" :key="issue" role="alert">{{ issue }}</p>
      <NCheckbox v-model:checked="form.management">启用本机管理 socket</NCheckbox>
      <NFormItem v-if="extraOptions.length" label="补充 CRL 签发者" :show-feedback="false">
        <NSelect
          multiple
          filterable
          clearable
          :value="extra"
          @update:value="(v) => (form.extra = v)"
          aria-label="补充 CRL 签发者"
          placeholder="按需选择其他签发者"
          :options="options(extraOptions)"
        />
      </NFormItem>
    </section>
  </div>
</template>
<style scoped>
.deployment-form,
.deployment-form > section {
  display: grid;
  min-width: 0;
  gap: var(--field-gap);
}
.deployment-form > section + section {
  padding-top: var(--section-gap);
  border-top: 1px solid #d8dfd7;
}
.deployment-form h3 {
  margin: 0;
  font-size: 1rem;
}
.route-field {
  display: grid;
  gap: 4px;
}
.add-route {
  justify-self: start;
}
.scope-hint {
  display: flex;
  align-items: baseline;
  gap: 8px;
  color: #64776b;
  font-size: 0.85rem;
}
.deployment-form small {
  margin: 0;
  overflow-wrap: anywhere;
}
</style>
