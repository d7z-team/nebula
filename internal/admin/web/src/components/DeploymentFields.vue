<script setup lang="ts">
import { computed, reactive, ref } from 'vue'
import { NAutoComplete, NButton, NCheckbox, NDynamicInput, NFormItem, NInput, NInputNumber, NSelect } from 'naive-ui'
import type { AutoCompleteOption } from 'naive-ui'
import { Trash2, Plus } from '@lucide/vue'
import ForwardList from './ForwardList.vue'
import ImportRouteFields from './ImportRouteFields.vue'
import ValueList from './ValueList.vue'
import NetworkList from './NetworkList.vue'
import { options } from '../forms'
import { networkErrors, socketIP } from '../network-fields'
import type { Deployment, Issuer, MemberSummary } from '../api'

const props = defineProps<{
  archivedPeers?: string[]
  initial?: Deployment
  cluster: Issuer
  members: MemberSummary[]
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
  defaultPath: initial?.PathPolicy.Default || 'auto',
  peerPaths: Object.entries(initial?.PathPolicy.Peers || {}).map(([address, mode]) => ({ address, mode })),
  management: initial?.Management || false,
  accept: (initial?.Routes.Accept || []).map((r) => ({ ...r })),
  routes: [...(initial?.Routes.Advertise || [])],
  vips: [...(initial?.AnycastIPs || [])],
  broadcast: initial?.Broadcast || false,
  multicast: initial?.Multicast.Enabled || false,
  groups: [...(initial?.Multicast.Groups || [])]
})
const ip = computed(() => form.mode !== 'none'),
  tun = computed(() => form.mode === 'tun')
const reserved = computed(() => [...(props.cluster?.Prefixes || []), ...(props.cluster?.Pools || [])])
const localAddresses = computed(() => props.primaryAddresses.map((ip) => socketIP(ip, false)?.address))
const memberAddressLimits = computed(() => ({
  within: props.cluster.Prefixes || [],
  reserved: props.cluster.Pools || []
}))
const otherMembers = computed(() =>
  props.members
    .flatMap((m) => m.Memberships || [])
    .filter(
      (m) =>
        m.Cluster === props.cluster.ID &&
        !localAddresses.value.includes(m.Addresses.ipv4) &&
        !localAddresses.value.includes(m.Addresses.ipv6)
    )
)
const gateways = computed(() => otherMembers.value.filter((m) => m.AdvertisedRoutes?.length))
const pathAddresses = computed(() =>
  otherMembers.value
    .flatMap(({ Grant, Addresses }) =>
      [Addresses.ipv4, Addresses.ipv6].map((value) => ({ label: value, value, text: Grant.Name + ' · ' + value }))
    )
    .sort((a, b) => a.text.localeCompare(b.text))
)
const defaultPathModes = [
  { label: '自动', value: 'auto' },
  { label: '仅直连', value: 'direct-only' }
]
const peerPathModes = [...defaultPathModes, { label: '仅中继', value: 'relay-only' }]
const destinations = computed(() => [...new Set(gateways.value.flatMap((g) => g.AdvertisedRoutes || []))].sort())
const meshForwards = ref<InstanceType<typeof ForwardList>>(),
  hostForwards = ref<InstanceType<typeof ForwardList>>()
const hasForwards = computed(() => !!(meshForwards.value?.rules.length || hostForwards.value?.rules.length))
const modes = computed(() => [
  { label: '用户态网络栈', value: 'netstack' },
  { label: '宿主提供的 VPN 接口', value: 'external', disabled: hasForwards.value },
  { label: 'Linux TUN', value: 'tun', disabled: hasForwards.value },
  { label: '仅组网（无网络接口）', value: 'none', disabled: hasForwards.value }
])
function integerError(text: string, min: number, max: number) {
  if (!text || text === '0') return ''
  const n = Number(text)
  return /^\d+$/.test(text) && Number.isSafeInteger(n) && n >= min && n <= max
    ? ''
    : '请填写 ' + min + '–' + max + ' 的整数。'
}
function memberAddressErrors(addresses: string[]) {
  return networkErrors(addresses, 'address', memberAddressLimits.value).map(
    (error, index) =>
      error ||
      (localAddresses.value.includes(socketIP(addresses[index], false)?.address) ? '请选择其他节点的集群主地址。' : '')
  )
}
const errors = computed(() => ({
  peers: networkErrors(form.peers, 'endpoint', { reserved: reserved.value }),
  peerPaths: memberAddressErrors(form.peerPaths.map((p) => p.address)),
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
        { within: props.cluster?.Routes || [], reserved: reserved.value }
      )
    : [],
  gateways: ip.value
    ? form.accept.map(({ via }) => {
        if (via === undefined) return ''
        if (!via.trim()) return '请填写网关的集群主地址。'
        return memberAddressErrors([via])[0]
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
    PathPolicy: {
      Default: form.defaultPath === 'auto' ? '' : form.defaultPath,
      Peers: Object.fromEntries(form.peerPaths.map(({ address, mode }) => [address.trim(), mode]))
    },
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
  return { Settings }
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
      <NFormItem class="default-path" label="默认连接方式" :show-feedback="false">
        <NSelect aria-label="默认连接方式" v-model:value="form.defaultPath" :options="defaultPathModes" />
      </NFormItem>
      <div class="list-field">
        <div class="field-label">指定节点的连接方式</div>
        <NDynamicInput v-if="form.peerPaths.length" v-model:value="form.peerPaths">
          <template #default="{ value, index }">
            <div class="grid path-rule">
              <NFormItem
                :show-label="false"
                :feedback="errors.peerPaths[index]"
                :show-feedback="!!errors.peerPaths[index]"
                :validation-status="errors.peerPaths[index] ? 'error' : undefined"
              >
                <NAutoComplete
                  v-model:value="value.address"
                  :input-props="{ 'aria-label': '路径策略节点主地址 ' + (index + 1), spellcheck: false }"
                  placeholder="选择节点或输入集群 IP"
                  :get-show="() => true"
                  :show-empty="false"
                  :render-label="(option: AutoCompleteOption) => String(option.text ?? option.label)"
                  :options="
                    pathAddresses.filter((p) => p.text.toLowerCase().includes(value.address.trim().toLowerCase()))
                  "
                />
              </NFormItem>
              <NFormItem :show-label="false" :show-feedback="false">
                <NSelect
                  :aria-label="'节点连接方式 ' + (index + 1)"
                  v-model:value="value.mode"
                  :options="peerPathModes"
                />
              </NFormItem>
            </div>
          </template>
          <template #action="{ index, remove }">
            <NButton
              class="path-rule-remove"
              quaternary
              :aria-label="'删除连接规则 ' + (index + 1)"
              @click="remove(index)"
            >
              <template #icon><Trash2 /></template>
            </NButton>
          </template>
        </NDynamicInput>
        <NButton
          class="add-item"
          secondary
          size="small"
          @click="form.peerPaths.push({ address: '', mode: form.defaultPath })"
        >
          <template #icon><Plus /></template>
          添加连接规则
        </NButton>
      </div>
      <NFormItem
        label="发送和中继限速（字节/秒）"
        :feedback="errors.rate"
        :validation-status="errors.rate ? 'error' : undefined"
        :show-feedback="!!errors.rate"
      >
        <NInput
          v-model:value="form.rate"
          placeholder="不限速"
          :input-props="{ 'aria-label': '发送和中继限速', inputmode: 'numeric' }"
        />
      </NFormItem>
      <div class="grid">
        <NFormItem label="逻辑通道总数上限" :show-feedback="false">
          <NInputNumber
            :input-props="{ 'aria-label': '逻辑通道总数上限' }"
            v-model:value="form.maxCircuits"
            :min="1"
            :max="Number.MAX_SAFE_INTEGER"
            :precision="0"
            placeholder="默认 512"
            clearable
          />
        </NFormItem>
        <NFormItem label="每个直连节点的入站通道上限" :show-feedback="false">
          <NInputNumber
            :input-props="{ 'aria-label': '每个直连节点的入站通道上限' }"
            v-model:value="form.circuitsPerNeighbor"
            :min="1"
            :max="Number.MAX_SAFE_INTEGER"
            :precision="0"
            :placeholder="'默认 ' + Math.ceil((form.maxCircuits || 512) / 2)"
            clearable
          />
        </NFormItem>
      </div>
      <NCheckbox v-model:checked="form.relay">为其他节点中继流量</NCheckbox>
    </section>
    <section>
      <h3>网络接口</h3>
      <div class="grid">
        <NFormItem label="接口模式">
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
          <NInput
            v-model:value="form.device"
            placeholder="waysplice0"
            :input-props="{ 'aria-label': 'TUN 接口名称' }"
          />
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
      <small v-if="hasForwards">切换接口模式前，请先删除现有端口映射。</small>
    </section>
    <section v-if="ip">
      <h3>路由与服务地址</h3>
      <div class="list-field">
        <NetworkList
          label="向集群发布的网段"
          placeholder="192.0.2.0/24"
          v-model="form.routes"
          :errors="errors.routes"
        />
        <div v-if="routes?.length" class="scope-hint">
          <span>授权范围</span>
          <ValueList :values="routes" />
        </div>
      </div>
      <div class="list-field">
        <div class="field-label">通过集群访问的网段</div>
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
            <NButton quaternary :aria-label="'删除目标网段 ' + (index + 1)" @click="remove(index)">
              <template #icon><Trash2 /></template>
            </NButton>
          </template>
        </NDynamicInput>
        <NButton class="add-item" secondary size="small" @click="form.accept.push({ prefix: '' })">
          <template #icon><Plus /></template>
          添加目标网段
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
      <h3>端口映射</h3>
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
      <h3>本机管理</h3>
      <NCheckbox v-model:checked="form.management">启用本机状态查询和管理</NCheckbox>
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
  border-top: 1px solid var(--line);
}
.deployment-form h3 {
  margin: 0;
  font-size: 1rem;
}
.list-field {
  display: grid;
  gap: 4px;
}
.add-item {
  justify-self: start;
}
.default-path {
  max-inline-size: 18rem;
}
.path-rule {
  flex: 1;
  min-inline-size: 0;
  margin-inline-end: 8px;
  gap: 8px;
}
.path-rule-remove {
  align-self: start;
  flex-shrink: 0;
}
@container (width > 28rem) {
  .path-rule {
    grid-template-columns: minmax(0, 2fr) minmax(0, 1fr);
  }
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
