<script setup lang="ts">
import { computed, ref, shallowRef, watch, h } from 'vue'
import { useRouter, useRoute, type RouteLocationRaw } from 'vue-router'
import {
  NAlert,
  NButton,
  NModal,
  NFormItem,
  NSpin,
  NTree,
  NInput,
  NSelect,
  NTabs,
  NTabPane,
  NDropdown,
  NForm,
  NTag,
  NEmpty,
  useDialog,
  type TreeOption
} from 'naive-ui'
import { ArrowLeft, ChevronDown, FileCheck, FileKey, Search, Settings, Shield } from '@lucide/vue'
import { unzipSync } from 'fflate'
import {
  json,
  operationError,
  request,
  send,
  type Credential,
  type Decision,
  type Target,
  type IssuerInput,
  unlockIssuer,
  type Issuer,
  type MemberInput,
  type Member,
  type MemberDetails,
  type Leaf
} from '../api'
import { act, busy, error, inventory, notice, sync, type Bundle } from '../workspace'
import { date, saveFile } from '../forms'
import IssuerForm from '../components/IssuerForm.vue'
import MemberForm from '../components/MemberForm.vue'
import BundlePreview from '../components/BundlePreview.vue'
import DeploymentFields from '../components/DeploymentFields.vue'
import ClusterDefaults from '../components/ClusterDefaults.vue'
import MemberRenewal from '../components/MemberRenewal.vue'
import SigningService from '../components/SigningService.vue'
import IssuerLists from '../components/IssuerLists.vue'
import ValueList from '../components/ValueList.vue'
import RecordTable from '../components/RecordTable.vue'
import DecisionImpact from '../components/DecisionImpact.vue'
const bundle = shallowRef<(Bundle & { peer: string }) | null>(null)
const clipboard = navigator.clipboard
const route = useRoute(),
  router = useRouter(),
  dialog = useDialog()
const root = computed(() => inventory.value.Issuers.find((c) => c.ID === 'root'))
const clusters = computed(() => inventory.value.Issuers.filter((c) => c.Role === 'cluster'))
const clusterFilter = computed(() => clusters.value.find((c) => c.ID === route.query.cluster)?.ID || '')
function certificatePage(selected = '', tab = 'overview', action = '', filter?: string) {
  if (filter === undefined && clusterFilter.value) {
    const [role, id, scope] = selected.split('/')
    let group: string | undefined
    if (role === 'ca') group = inventory.value.Issuers.find((c) => c.ID === id)?.Cluster
    else if (role === 'grant' && clusters.value.some((c) => c.ID === scope)) group = scope
    filter = group || clusterFilter.value
  }
  return {
    name: 'certificates',
    query: {
      selected: selected || undefined,
      tab: tab === 'overview' ? undefined : tab,
      action: action || undefined,
      cluster: filter || undefined
    }
  }
}
function targetKey(t: Target) {
  return t.Kind + '/' + t.ID + (t.Cluster ? '/' + t.Cluster : '')
}
function inCluster(path: string, cluster = selectedCluster.value) {
  if (!cluster) return path
  return path + (path.includes('?') ? '&' : '?') + 'cluster=' + encodeURIComponent(cluster)
}
const selected = computed(() => (typeof route.query.selected === 'string' ? route.query.selected : '')),
  action = computed(() => (typeof route.query.action === 'string' ? route.query.action : '')),
  query = ref(''),
  roleFilter = ref(''),
  statusFilter = ref('current'),
  alias = ref(''),
  deployment = ref<InstanceType<typeof DeploymentFields>>()
const labels: Record<string, string> = {
  root: '根 CA',
  cluster: '集群 CA',
  site: '站点 CA',
  'identity-ca': '身份 CA',
  identity: '节点身份',
  grant: '集群授权',
  active: '有效',
  expiring: '30 天内到期',
  expired: '已过期',
  archived: '已归档',
  pending: '待吊销',
  revoked: '已吊销',
  'ancestor-revoked': '上级已吊销'
}
const selection = computed(() => selected.value.split('/'))
const kind = computed(() => selection.value[0]),
  id = computed(() => selection.value[1]),
  selectedCluster = computed(() => (kind.value === 'grant' ? selection.value[2] || '' : ''))
const ca = computed(() =>
  kind.value === 'ca' && selection.value.length === 2
    ? inventory.value.Issuers.find((c) => c.ID === id.value)
    : undefined
)
const summary = computed(() =>
  kind.value === 'identity' || kind.value === 'grant'
    ? inventory.value.Members.find((m) => m.Peer === id.value)
    : undefined
)
const membership = computed(() => summary.value?.Memberships?.find((m) => m.Cluster === selectedCluster.value))
const cluster = computed(() =>
  clusters.value.find((c) => c.ID === (selectedCluster.value || ca.value?.Cluster || clusterFilter.value))
)
const member = shallowRef<Member>()
const loadingMember = ref(false)
const current = computed(() => ca.value || (kind.value === 'grant' ? member.value?.Grant : member.value?.Identity))
const serviceTarget = computed(() => route.query.service)
const externalService = computed(() =>
  inventory.value.Issuers.find((i) => !i.CanIssue && serviceTarget.value === 'ca/' + i.ID)
)
function openService(issuer?: Issuer) {
  return router.push({
    query: { ...route.query, service: issuer && !issuer.CanIssue ? 'ca/' + issuer.ID : 'workspace' }
  })
}
function closeService(saved = false) {
  const query = { ...route.query }
  delete query.service
  returnToLocation({ query })
  if (saved) notice.value = '证书服务设置已更新。受影响的节点需重新安装部署配置并重启。'
}
const deploymentIssue = computed(() => {
  const m = member.value
  if (!m?.Grant) return '尚未签发集群授权'
  if (m.Grant.RevokedBy) return '该授权已被 ' + m.Grant.RevokedBy + ' 吊销。吊销清单 #' + m.Grant.RevokedCRL
  if (m.Identity.Archived || m.Identity.State === 'pending') return '节点身份' + labels[m.Identity.State]
  if (m.Grant.Archived || m.Grant.State === 'pending') return '集群授权' + labels[m.Grant.State]
  return operationError(m.ExportIssue)
})
const history = computed(() => (kind.value === 'grant' ? member.value?.Grants || [] : member.value?.Identities || []))
const creating = computed(() => action.value.startsWith('new-'))
const formKind = computed(
  () =>
    (action.value === 'renew' ? kind.value : action.value.replace('new-', '')) as
      | 'identity'
      | 'grant'
      | 'pair'
      | 'change'
      | 'readmit'
      | 'reissue'
)
const pendingList = computed(() =>
  inventory.value.Pending.filter((p) => p.Affected.some((t) => targetKey(t) === selected.value))
)
function select(key: string, section = 'overview') {
  return router.push(certificatePage(key, section))
}
function openPanel(name: string) {
  return router.push(certificatePage(selected.value, tab.value, name))
}
function returnTo(key = selected.value, section = tab.value) {
  returnToLocation(certificatePage(key, section))
}
function returnToLocation(location: RouteLocationRaw) {
  if (router.options.history.state.back === router.resolve(location).fullPath) router.back()
  else void router.replace(location)
}
type Row = { key: string; parent: string; certificate: Credential; detail: string; search: string; clusters: string[] }
const rows = computed(() => {
  const list: Row[] = inventory.value.Issuers.map((c) => ({
    key: 'ca/' + c.ID,
    parent: c.Parent ? 'ca/' + c.Parent : '',
    certificate: c,
    detail: c.ID,
    search: c.ID,
    clusters: [c.Cluster]
  }))
  for (const m of inventory.value.Members) {
    list.push({
      key: 'identity/' + m.Peer,
      parent: 'ca/' + m.IdentityIssuer,
      certificate: m.Identity,
      detail: m.Peer.slice(0, 10),
      search: [m.Peer, ...(m.Identity.HistoryKeys || [])].join(' '),
      clusters: (m.Memberships || []).map((m) => m.Cluster)
    })
    for (const grant of m.Memberships || []) {
      list.push({
        key: targetKey({ Kind: 'grant', ID: m.Peer, Cluster: grant.Cluster }),
        parent: 'ca/' + grant.Issuer,
        certificate: grant.Grant,
        detail: grant.Addresses.ipv4,
        search: [m.Peer, grant.Addresses.ipv4, grant.Addresses.ipv6, ...(grant.Grant.HistoryKeys || [])].join(' '),
        clusters: [grant.Cluster]
      })
    }
  }
  return list
})
const children = computed(() => rows.value.filter((r) => r.parent === selected.value))
const tree = computed(() => {
  const q = query.value.trim().toLowerCase(),
    options = new Map<string, TreeOption>(),
    roots: TreeOption[] = []
  for (const row of rows.value) {
    const c = row.certificate
    const filter = clusterFilter.value
    if (filter && row.key !== 'ca/root' && !row.clusters.includes(filter)) continue
    if (
      (roleFilter.value && roleFilter.value !== c.Role) ||
      (statusFilter.value === 'current' && c.Archived) ||
      (statusFilter.value === 'archived' && !c.Archived) ||
      (statusFilter.value === 'revoked' && !['revoked', 'ancestor-revoked'].includes(c.State)) ||
      (['pending', 'expiring', 'expired'].includes(statusFilter.value) && c.State !== statusFilter.value)
    )
      continue
    if (q && ![row.search, c.Subject, c.Name, c.Fingerprint, c.Serial].join(' ').toLowerCase().includes(q)) continue
    let r: Row | undefined = row
    while (r && !options.has(r.key)) {
      const parent: string = r.parent
      options.set(r.key, {
        key: r.key,
        label: r.certificate.Name,
        role: r.certificate.Role,
        detail: r.detail,
        children: []
      })
      r = byKey.value.get(parent)
    }
  }
  for (const row of rows.value) {
    const opt = options.get(row.key)
    if (!opt) continue
    const parent = options.get(row.parent)
    if (parent) parent.children!.push(opt)
    else roots.push(opt)
  }
  for (const opt of options.values()) if (!opt.children!.length) delete opt.children
  return roots
})
const byKey = computed(() => new Map(rows.value.map((r) => [r.key, r])))
let loadedMember = ''
watch(
  [selected, summary, membership],
  async ([key, row, grant], _, invalidate) => {
    if (!row || !byKey.value.has(key)) {
      member.value = undefined
      loadingMember.value = false
      return
    }
    if (loadedMember !== key) member.value = undefined
    loadingMember.value = true
    let active = true
    invalidate(() => {
      active = false
    })
    try {
      const details = await json<MemberDetails>(inCluster('members/' + row.Peer, grant?.Cluster))
      if (active) {
        loadedMember = key
        member.value = {
          ...row,
          ...details,
          Name: grant?.Grant.Name || row.Identity.Name,
          Grant: grant?.Grant,
          Issuer: grant?.Issuer || '',
          Addresses: grant?.Addresses
        }
      }
    } catch (e) {
      if (active) {
        member.value = undefined
        error.value = operationError(e)
      }
    } finally {
      if (active) loadingMember.value = false
    }
  },
  { immediate: true }
)
function renderLabel({ option }: { option: TreeOption }) {
  return h('span', { class: 'tree-label', title: [option.label, option.detail].join(' · ') }, [
    h(option.role === 'identity' ? FileKey : option.role === 'grant' ? FileCheck : Shield, {
      size: 15,
      'aria-hidden': true
    }),
    h('span', { class: 'tree-text' }, [
      h('span', option.label as string),
      h('small', labels[option.role as string] + (option.label === option.detail ? '' : ' · ' + option.detail))
    ])
  ])
}
const tab = computed(() => {
  const section = route.query.tab
  if (
    ca.value &&
    (section === 'crl' || section === 'children' || (section === 'defaults' && ca.value.Role === 'cluster'))
  )
    return section
  if (section === 'history' && (membership.value || (kind.value === 'identity' && summary.value))) return section
  if (section === 'deployment' && membership.value) return section
  return 'overview'
})
function tabButton(section: string) {
  return {
    role: 'button',
    tabindex: 0,
    'aria-pressed': tab.value === section,
    onKeydown: (event: KeyboardEvent) => {
      if (event.key !== 'Enter' && event.key !== ' ') return
      event.preventDefault()
      void select(selected.value, section)
    }
  }
}
const editors = computed<Record<string, string | false | undefined>>(() => {
  const row = byKey.value.get(selected.value)?.certificate
  const can = row?.Actions || []
  const rootActive = root.value && !root.value.Issue
  const clusterActive = clusters.value.some((c) => !c.Issue && !c.Archived)
  return {
    ca:
      (!root.value || inventory.value.Issuers.some((i) => i.Limits && i.Limits.RemainingCADepth !== 0)) && '添加签发者',
    'new-identity': rootActive && '登记或签发身份',
    'new-pair': rootActive && clusterActive && '签发部署凭据',
    policy: row && (kind.value === 'identity' || kind.value === 'grant') && '编辑自动续约',
    alias: row && '编辑显示名称',
    renew:
      can.includes('renew') && (row?.CanIssue ? (kind.value === 'grant' ? '续签授权' : '续签身份') : '导入已签发证书'),
    grant:
      can.includes('grant') &&
      clusters.value.some((c) => !c.Issue && !summary.value?.Memberships?.some((m) => m.Cluster === c.ID)) &&
      '签发集群授权',
    change: can.includes('replace') && '修改授权',
    reissue: can.includes('reissue') && '重新核验并签发身份',
    readmit: can.includes('readmit') && '重新授权加入集群'
  }
})
const editorTitle = computed(() =>
  Object.hasOwn(editors.value, action.value) ? editors.value[action.value] || undefined : undefined
)
const showEditor = computed(() => !!editorTitle.value && (creating.value || action.value === 'ca' || !!current.value))
watch(
  () => route.fullPath,
  () => {
    dialog.destroyAll()
    alias.value = byKey.value.get(selected.value)?.certificate.Name || ''
    const validAction = !!editorTitle.value || (action.value === 'preview' && kind.value === 'grant')
    if ((action.value && !validAction) || (route.query.tab && route.query.tab !== tab.value)) {
      void router.replace(certificatePage(selected.value, tab.value, validAction ? action.value : ''))
    }
  },
  { immediate: true }
)

async function readBundle(response: Response, name: string): Promise<Bundle> {
  const blob = await response.blob()
  return { blob, files: unzipSync(new Uint8Array(await blob.arrayBuffer())), name }
}
watch(
  () => route.fullPath,
  async (_, __, onCleanup) => {
    if (action.value !== 'preview') {
      bundle.value = null
      return
    }
    if (bundle.value?.peer === selected.value) return
    bundle.value = null
    const row = membership.value
    if (!row) {
      error.value = '找不到此集群授权。'
      return
    }
    let active = true
    onCleanup(() => {
      active = false
    })
    try {
      const archive = await readBundle(await request(inCluster('members/' + id.value + '/bundle')), row.Grant.Name)
      if (active) bundle.value = { ...archive, peer: selected.value }
    } catch (e) {
      if (active) error.value = operationError(e)
    }
  },
  { immediate: true }
)

async function saveCA(data: IssuerInput) {
  const saved = await act(async () => {
    await request('issuers', data)
    return sync()
  })
  if (saved) returnTo('ca/' + data.ID, 'overview')
}
async function saveLeaf(data: MemberInput, cluster: string) {
  if (action.value === 'change') return review(data)
  const fresh = creating.value,
    scope = formKind.value
  const result = await act(async () => {
    const response = await request(inCluster(fresh ? 'members' : 'members/' + id.value + '/' + scope, cluster), data)
    const peer = response.headers.get('X-Waysplice-Peer')!
    const archive =
      response.status === 204 ? null : await readBundle(response, data.Name || member.value?.Name || 'deployment')
    return { peer, archive }
  })
  if (!result) return
  const { peer, archive } = result
  const identity = scope === 'identity' || scope === 'reissue'
  const key = targetKey({ Kind: identity ? 'identity' : 'grant', ID: peer, Cluster: cluster })
  if (archive) {
    await router.replace(certificatePage(key))
    bundle.value = { ...archive, peer: key }
    await router.push(certificatePage(key, 'overview', 'preview'))
    await act(sync)
  } else {
    // The mutation has committed even if the following inventory read fails.
    const refreshed = await act(sync)
    const refreshError = error.value
    const section = key === selected.value ? tab.value : 'overview'
    if (refreshed) returnTo(key, section)
    else {
      await router.replace(certificatePage(key, section))
      error.value = refreshError
      return
    }
  }
  if (identity) {
    const operation = fresh ? '身份已登记' : scope === 'reissue' ? '身份已重新签发' : '身份已续签'
    notice.value =
      operation + '，有效至 ' + date(inventory.value.Members.find((m) => m.Peer === peer)?.Identity.Expires) + '。'
  }
  if (scope === 'readmit') notice.value = '新集群授权已签发。'
  if (!fresh && scope === 'grant') notice.value = '授权已签发，原路径更新证书后可重载。'
}
async function saveAlias() {
  const saved = await act(async () => {
    await request(inCluster('alias/' + kind.value + '/' + id.value), { Name: alias.value }, 'PUT')
    return sync()
  })
  if (saved) returnTo()
}
function saveDeployment() {
  if (!deployment.value || deployment.value.invalid || !current.value?.Actions?.includes('edit-deployment')) return
  void act(async () => {
    await request(inCluster('members/' + id.value + '/deployment'), deployment.value!.values(), 'PUT')
    await sync()
    notice.value = '部署配置已保存。重新导出并安装后重启服务。'
  })
}
const decisionTitle = computed(
  () =>
    ({
      ca: '吊销并停用 CA',
      grant: '吊销并移出集群',
      identity: '吊销并退役身份'
    })[kind.value] || '确认'
)
async function review(change?: MemberInput) {
  const target = { Kind: kind.value, ID: id.value, Cluster: selectedCluster.value || undefined },
    label = change ? '确认授权变更' : decisionTitle.value
  const show = (w: Decision) =>
    dialog.warning({
      title: label,
      content: () => h(DecisionImpact, { decision: w, change, name: current.value?.Name || target.ID }),
      positiveText: label,
      negativeText: '取消',
      onPositiveClick: async () => {
        const done = await act(async () => {
          const res = await send('decisions', { ...target, Change: change, Token: w.Token })
          if (res.status === 409) {
            const latest = await res.json()
            show(latest)
            return
          }
          if (!res.ok) throw new Error(await res.text())
          const result: Decision = await res.json()
          await sync()
          notice.value = !result.Completed
            ? '待外部签发者更新名单。'
            : change
              ? '授权已更新。请安装新部署包。变更地址、签发者或部署设置时重启节点，仅换证时可重载。'
              : '变更已保存。'
          return true
        })
        if (done && change) returnTo()
      }
    })
  await act(async () => show(await json<Decision>('decisions', { ...target, Change: change })))
}
function revoke(v: Leaf) {
  dialog.warning({
    title: '吊销此版本',
    content: v.Issuer + ' · ' + v.Serial,
    positiveText: '确认吊销',
    negativeText: '取消',
    onPositiveClick: () =>
      act(async () => {
        await request(
          inCluster(
            'history/' + kind.value + '/' + id.value + '/' + v.Serial + '?issuer=' + encodeURIComponent(v.Issuer)
          ),
          {}
        )
        await sync()
        notice.value = '吊销清单已更新。'
      })
  })
}
function canSign(issuer: string) {
  return inventory.value.Issuers.find((i) => i.ID === issuer)?.CanIssue
}
</script>
<template>
  <header class="workspace-bar">
    <div class="workspace-heading">
      <h1>证书</h1>
      <NSelect
        v-if="clusters.length"
        class="cluster-filter"
        aria-label="集群筛选"
        :value="clusterFilter"
        :options="[{ label: '全部集群', value: '' }, ...clusters.map((c) => ({ label: c.Name, value: c.ID }))]"
        @update:value="(filter) => router.push(certificatePage(filter ? 'ca/' + filter : '', 'overview', '', filter))"
      />
    </div>
    <div v-if="action !== 'preview'" class="actions">
      <NButton secondary :disabled="busy" @click="openService()">
        <template #icon><Settings /></template>
        证书服务
      </NButton>
      <NButton v-if="rows.length && editors.ca" secondary :disabled="busy" @click="openPanel('ca')">添加签发者</NButton>
      <NDropdown
        v-if="editors['new-identity']"
        trigger="click"
        :options="[
          { key: 'new-identity', label: '登记或签发身份' },
          {
            key: 'new-pair',
            label: '签发部署凭据',
            disabled: !editors['new-pair']
          }
        ]"
        @select="openPanel"
      >
        <NButton type="primary" icon-placement="right" :disabled="busy">
          添加证书
          <template #icon><ChevronDown /></template>
        </NButton>
      </NDropdown>
    </div>
  </header>
  <div v-if="!showEditor && (error || notice)" class="workspace-status">
    <NAlert v-if="error" type="error" role="alert">{{ error }}</NAlert>
    <NAlert v-if="notice" type="success" closable @close="notice = ''">
      <span role="status">{{ notice }}</span>
    </NAlert>
  </div>
  <template v-if="action === 'preview'">
    <BundlePreview v-if="bundle" :bundle="bundle" @close="returnTo()" />
    <div v-else class="card preview-pending selection-state form">
      <NSpin v-if="!error" role="status" aria-label="正在读取部署包" />
      <NButton secondary @click="returnTo()">关闭预览</NButton>
    </div>
  </template>
  <section v-else-if="!rows.length" class="card empty-workspace">
    <NEmpty description="尚无签发者">
      <template #extra><NButton type="primary" @click="openPanel('ca')">创建或导入根 CA</NButton></template>
    </NEmpty>
  </section>
  <div v-else class="workbench" :class="{ chosen: !!selected }">
    <section class="card picker" aria-label="证书目录">
      <NInput
        placeholder="名称、IP、指纹或序列号"
        clearable
        v-model:value="query"
        :input-props="{ 'aria-label': '搜索证书' }"
      >
        <template #prefix><Search :size="16" aria-hidden="true" /></template>
      </NInput>
      <div class="filters">
        <NSelect
          aria-label="证书类型"
          v-model:value="roleFilter"
          :options="[
            { value: '', label: '全部类型' },
            ...['root', 'identity-ca', 'cluster', 'site', 'identity', 'grant'].map((value) => ({
              value,
              label: labels[value]
            }))
          ]"
        />
        <NSelect
          aria-label="证书状态"
          v-model:value="statusFilter"
          :options="[
            { value: 'current', label: '未归档' },
            { value: 'all', label: '全部状态' },
            ...['archived', 'revoked', 'expiring', 'expired', 'pending'].map((value) => ({
              value,
              label: labels[value]
            }))
          ]"
        />
      </div>
      <div v-if="tree.length" class="certificate-tree" role="tree" aria-label="证书树">
        <NTree
          :key="[query, roleFilter, statusFilter].join('/')"
          ellipsis
          virtual-scroll
          :data="tree"
          :selected-keys="[selected]"
          :render-label="renderLabel"
          :node-props="
            ({ option }) => ({
              role: 'treeitem',
              'aria-label': option.label + ' ' + labels[option.role as string] + ' ' + option.detail,
              'aria-selected': option.key === selected
            })
          "
          default-expand-all
          block-line
          :cancelable="false"
          @update:selected-keys="(k) => k.length && select(String(k[0]))"
        />
      </div>
      <NEmpty v-else description="没有匹配的证书" />
    </section>
    <section v-if="current" :key="selected" class="card detail">
      <NButton class="back-tree" text type="primary" @click="select('')">
        <template #icon><ArrowLeft /></template>
        返回证书树
      </NButton>
      <div class="card-title">
        <h2>
          <span>{{ current.Name }}</span>
          <NTag size="small" :bordered="false">{{ labels[current.Role] }}</NTag>
          <NTag v-if="kind === 'grant' && cluster" size="small" :bordered="false">{{ cluster.Name }}</NTag>
          <NTag v-if="current.State !== 'active'" size="small" :type="current.RevokedBy ? 'error' : 'warning'">
            {{ labels[current.State] }}
          </NTag>
        </h2>
        <div class="object-actions">
          <NButton v-if="editors.reissue" secondary @click="openPanel('reissue')">
            {{ editors.reissue }}
          </NButton>
          <NButton v-if="editors.readmit" type="primary" @click="openPanel('readmit')">
            {{ editors.readmit }}
          </NButton>
          <NButton
            v-if="editors.renew"
            :type="editors.readmit || editors.grant ? 'default' : 'primary'"
            @click="openPanel('renew')"
          >
            {{ editors.renew }}
          </NButton>
          <NButton v-if="editors.grant" type="primary" @click="openPanel('grant')">
            {{ editors.grant }}
          </NButton>
          <NButton
            v-if="kind === 'grant' && member?.Grant && !member.ExportIssue"
            secondary
            @click="router.push(certificatePage(selected, 'overview', 'preview'))"
          >
            预览部署包
          </NButton>
          <NDropdown
            trigger="click"
            :options="[
              ...(editors.change ? [{ key: 'change', label: editors.change }] : []),
              { key: 'alias', label: '编辑显示名称' },
              ...(current.Actions?.includes('retire')
                ? [
                    { type: 'divider' as const, key: 'divider' },
                    { key: 'delete', label: decisionTitle }
                  ]
                : [])
            ]"
            @select="(k) => (k === 'delete' ? review() : openPanel(k))"
          >
            <NButton secondary icon-placement="right">
              更多
              <template #icon><ChevronDown /></template>
            </NButton>
          </NDropdown>
        </div>
      </div>

      <NTabs
        :value="tab"
        class="detail-tabs"
        pane-class="detail-pane"
        :pane-style="{ padding: 'var(--panel-padding)' }"
        type="line"
        show-scroll-button
        @update:value="(section) => select(selected, section)"
      >
        <NTabPane name="overview" tab="概览" :tab-props="tabButton('overview')">
          <NAlert v-if="current.Issue && !current.RevokedBy" type="warning">{{ operationError(current.Issue) }}</NAlert>
          <RecordTable
            v-for="w in pendingList"
            :key="w.Token"
            label="吊销进度"
            :columns="['签发者', '状态', '清单或待撤销序列号']"
          >
            <tr v-for="(number, issuer) in w.Signed" :key="issuer">
              <td>{{ issuer }}</td>
              <td>已签署</td>
              <td>清单 #{{ number }}</td>
            </tr>
            <tr v-for="(serials, issuer) in w.External" :key="issuer">
              <td>{{ issuer }}</td>
              <td>待外部名单</td>
              <td><ValueList :values="serials" /></td>
            </tr>
          </RecordTable>
          <div class="overview">
            <section class="record-section">
              <div class="section-heading">
                <h3>证书信息</h3>
                <NButton
                  v-if="ca"
                  text
                  type="primary"
                  size="small"
                  @click="
                    act(async () =>
                      saveFile(await (await request('issuers/' + ca!.ID + '/ca.pem')).blob(), ca!.ID + '.pem')
                    )
                  "
                >
                  导出公共证书
                </NButton>
                <NButton
                  v-if="kind === 'identity' && member"
                  text
                  type="primary"
                  size="small"
                  @click="
                    act(async () =>
                      saveFile(
                        await (
                          await request(
                            'history/identity/' +
                              id +
                              '/' +
                              member!.Identity.Serial +
                              '?issuer=' +
                              member!.IdentityIssuer
                          )
                        ).blob(),
                        'node.pem'
                      )
                    )
                  "
                >
                  导出身份证书
                </NButton>
                <NButton
                  v-if="kind === 'grant' && editors.renew"
                  text
                  type="primary"
                  size="small"
                  @click="
                    act(async () =>
                      saveFile(await (await request(inCluster('members/' + id + '/grant.pem'))).blob(), 'grant.pem')
                    )
                  "
                >
                  导出集群授权
                </NButton>
              </div>
              <dl>
                <template v-if="current.RevokedBy">
                  <dt>吊销方</dt>
                  <dd>{{ current.RevokedBy }}</dd>
                  <dt>吊销清单编号</dt>
                  <dd>#{{ current.RevokedCRL }}</dd>
                  <dt>被吊销的证书序列号</dt>
                  <dd>
                    <code>{{ current.RevokedSerial }}</code>
                  </dd>
                </template>
                <dt>证书主题</dt>
                <dd>{{ current.Subject }}</dd>
                <dt>直属签发者</dt>
                <dd>
                  {{ ca ? ca.Parent || '自签根' : kind === 'identity' ? member?.IdentityIssuer : member?.Issuer }}
                </dd>
                <dt>有效至</dt>
                <dd>{{ date(current.Expires) }}</dd>
                <dt>序列号</dt>
                <dd class="serial">{{ current.Serial }}</dd>
                <dt>证书指纹（SHA-256）</dt>
                <dd class="copy-field">
                  <code>{{ current.Fingerprint }}</code>
                  <NButton text @click="act(() => clipboard.writeText(current!.Fingerprint))">复制</NButton>
                </dd>
              </dl>
            </section>
            <section v-if="ca" class="record-section">
              <h3>签发与吊销</h3>
              <dl>
                <dt>签发方式</dt>
                <dd class="copy-field">
                  {{ ca.KeyState === 'external' ? '外部签发' : ca.KeyState === 'locked' ? '私钥待解锁' : '本机可签发' }}
                  <NButton
                    v-if="ca.KeyState === 'locked'"
                    text
                    type="primary"
                    @click="
                      act(async () => {
                        await unlockIssuer(ca!.ID)
                        await sync()
                      })
                    "
                  >
                    解锁私钥
                  </NButton>
                </dd>
                <dt>扩展密钥用途</dt>
                <dd>
                  <ValueList v-if="ca.ExtendedKeyUsage?.length" :values="ca.ExtendedKeyUsage" />
                  <span v-else>未限制</span>
                </dd>
                <template v-if="ca.Limits">
                  <dt>可再委派的 CA 层数</dt>
                  <dd>{{ ca.Limits.RemainingCADepth < 0 ? '不限' : ca.Limits.RemainingCADepth }}</dd>
                </template>
                <dt class="service-address">节点访问地址</dt>
                <dd class="service-address">
                  <ValueList v-if="ca.ServiceURLs?.length" :values="ca.ServiceURLs" />
                  <span v-else>未配置</span>
                  <div class="copy-field">
                    <small v-if="ca.ServiceURLs?.length">
                      {{ ca.CanIssue ? '来自工作目录' : ca.ExternalServices?.length ? '外部服务' : '继承上级 CA' }}
                    </small>
                    <NButton text type="primary" @click="openService(ca)">设置地址</NButton>
                  </div>
                </dd>
                <dt class="service-address">本 CA 的 CRL 发布地址</dt>
                <dd class="service-address">
                  <ValueList v-if="ca.DistributionPoints?.length" :values="ca.DistributionPoints" />
                  <span v-else>未配置</span>
                </dd>
                <template v-if="ca.Cluster">
                  <dt>成员网段</dt>
                  <dd><ValueList :values="ca.Prefixes" /></dd>
                  <dt>可授权的下游网段</dt>
                  <dd><ValueList :values="ca.Routes" /></dd>
                  <dt>任播池</dt>
                  <dd><ValueList :values="ca.Pools" /></dd>
                </template>
                <dt>吊销清单编号</dt>
                <dd>#{{ ca.Number }}</dd>
                <dt>清单有效至</dt>
                <dd>{{ date(ca.NextUpdate) }}</dd>
              </dl>
            </section>
            <section v-if="member" class="record-section">
              <h3>{{ kind === 'grant' ? '集群权限' : '节点信息' }}</h3>
              <dl>
                <MemberRenewal area="overview" :member="member" :role="kind" @edit="openPanel('policy')" />
                <dt>节点 ID</dt>
                <dd class="copy-field">
                  <code>{{ member.Peer }}</code>
                  <NButton
                    v-if="kind === 'identity'"
                    text
                    @click="
                      act(async () => {
                        await clipboard.writeText('revocation:\n  deny_peers:\n    - ' + member!.Peer)
                        notice = '已复制本地拒绝规则。'
                      })
                    "
                  >
                    复制本地拒绝规则
                  </NButton>
                </dd>
                <template v-if="kind === 'grant'">
                  <dt>IPv4 主地址</dt>
                  <dd>
                    <code>{{ member.Addresses?.ipv4 }}</code>
                  </dd>
                  <dt>IPv6 主地址</dt>
                  <dd>
                    <code>{{ member.Addresses?.ipv6 }}</code>
                  </dd>
                  <dt>允许节点发布的网段</dt>
                  <dd><ValueList :values="member.Routes" /></dd>
                  <dt>允许节点使用的任播地址</dt>
                  <dd><ValueList :values="member.VIPs" /></dd>
                </template>
                <template v-if="kind === 'grant'">
                  <dt>节点身份</dt>
                  <dd><NButton text type="primary" @click="select('identity/' + id)">查看节点身份</NButton></dd>
                </template>
              </dl>
            </section>
          </div>
          <section v-if="kind === 'identity' && member?.Memberships?.length" class="record-section">
            <h3>集群成员资格</h3>
            <RecordTable label="集群成员资格" :columns="['集群', 'IPv4 / IPv6', '授权状态']">
              <tr v-for="m in member.Memberships" :key="m.Cluster">
                <td>
                  <NButton
                    text
                    type="primary"
                    class="record-link"
                    @click="select(targetKey({ Kind: 'grant', ID: id, Cluster: m.Cluster }))"
                  >
                    {{ clusters.find((c) => c.ID === m.Cluster)?.Name || m.Cluster }}
                  </NButton>
                </td>
                <td><ValueList :values="[m.Addresses.ipv4, m.Addresses.ipv6]" /></td>
                <td>{{ labels[m.Grant.State] }}</td>
              </tr>
            </RecordTable>
          </section>
          <NAlert v-if="kind === 'grant' && member?.ExportIssue" type="warning" title="部署包不可导出">
            {{ deploymentIssue }}
          </NAlert>
        </NTabPane>
        <NTabPane v-if="ca" name="children" tab="已签发" :tab-props="tabButton('children')">
          <RecordTable
            v-if="children.length"
            label="已签发证书"
            :columns="['证书名称', '类型', '标识或地址', '状态', '有效至']"
          >
            <tr v-for="r in children" :key="r.key">
              <td>
                <NButton text type="primary" class="record-link" @click="select(r.key)">
                  {{ r.certificate.Name }}
                </NButton>
              </td>
              <td>{{ labels[r.certificate.Role] }}</td>
              <td>
                <code>{{ r.detail }}</code>
              </td>
              <td>{{ labels[r.certificate.State] }}</td>
              <td>{{ date(r.certificate.Expires) }}</td>
            </tr>
          </RecordTable>
          <NEmpty v-else description="尚无已签发证书" />
        </NTabPane>
        <NTabPane v-if="ca?.Role === 'cluster'" name="defaults" tab="部署默认值" :tab-props="tabButton('defaults')">
          <ClusterDefaults :ca="ca" />
        </NTabPane>
        <NTabPane v-if="ca" name="crl" tab="吊销清单" :tab-props="tabButton('crl')"><IssuerLists :ca="ca" /></NTabPane>
        <NTabPane
          v-if="kind === 'grant' && member && cluster"
          name="deployment"
          tab="部署配置"
          :tab-props="tabButton('deployment')"
        >
          <NForm
            class="deployment-editor"
            id="deployment-editor"
            :disabled="busy || !current.Actions?.includes('edit-deployment')"
            @submit.prevent="saveDeployment"
          >
            <fieldset :disabled="busy || !current.Actions?.includes('edit-deployment')">
              <DeploymentFields
                ref="deployment"
                :initial="member.Settings"
                :archived-peers="current.Archived ? member.Settings.StaticPeers || [] : undefined"
                :members="inventory.Members"
                :cluster="cluster"
                :primary-addresses="[member.Addresses?.ipv4 || '', member.Addresses?.ipv6 || '']"
                :routes="member.Routes || []"
                :vips="member.VIPs || []"
              />
            </fieldset>
          </NForm>
          <MemberRenewal
            area="deployment"
            :member="member"
            :role="kind"
            @issuer="(id) => select('ca/' + id, 'crl')"
            @address="openService"
          />
          <div v-if="current.Actions?.includes('edit-deployment')" class="form-footer deployment-footer">
            <NButton
              type="primary"
              attr-type="submit"
              form="deployment-editor"
              :loading="busy"
              :disabled="busy || deployment?.invalid"
            >
              保存部署配置
            </NButton>
          </div>
        </NTabPane>
        <NTabPane v-if="member" name="history" tab="签发历史" :tab-props="tabButton('history')">
          <RecordTable
            v-if="history.length"
            label="签发历史"
            :columns="['版本', '签发者 / 序列号', '有效期', '吊销记录', '操作']"
          >
            <tr v-for="v in [...history].reverse()" :key="v.Issuer + '/' + v.Serial">
              <td>
                {{
                  v.Serial === current.Serial &&
                  v.Issuer === (kind === 'identity' ? member.IdentityIssuer : member.Issuer)
                    ? '当前版本'
                    : '历史版本'
                }}
              </td>
              <td>
                {{ v.Issuer }}
                <code class="cell-line">{{ v.Serial }}</code>
              </td>
              <td>
                <time :datetime="v.From">{{ date(v.From) }}</time>
                <span class="cell-line">至 {{ date(v.Until) }}</span>
              </td>
              <td>
                <template v-if="v.RevokedAt">
                  吊销清单 #{{ v.CRL }}
                  <time class="cell-line" :datetime="v.RevokedAt">{{ date(v.RevokedAt) }}</time>
                </template>
                <span v-else>—</span>
              </td>
              <td>
                <div class="row-actions">
                  <NButton
                    text
                    size="small"
                    @click="
                      act(async () =>
                        saveFile(
                          await (
                            await request(
                              inCluster(
                                'history/' +
                                  kind +
                                  '/' +
                                  id +
                                  '/' +
                                  v.Serial +
                                  '?issuer=' +
                                  encodeURIComponent(v.Issuer)
                              )
                            )
                          ).blob(),
                          'certificate.pem'
                        )
                      )
                    "
                  >
                    导出证书
                  </NButton>
                  <NButton v-if="!v.RevokedAt && canSign(v.Issuer)" text size="small" type="error" @click="revoke(v)">
                    吊销此版本
                  </NButton>
                  <NButton v-else-if="!v.RevokedAt" text size="small" @click="select('ca/' + v.Issuer, 'crl')">
                    导入外部清单
                  </NButton>
                </div>
              </td>
            </tr>
          </RecordTable>
          <NEmpty v-else description="暂无签发记录" />
        </NTabPane>
      </NTabs>
    </section>
    <section v-else class="card selection-state">
      <NSpin v-if="loadingMember" role="status" aria-label="正在读取证书" />
      <NEmpty v-else :description="!selected ? '选择证书' : byKey.has(selected) ? '无法读取证书' : '找不到此证书'">
        <template v-if="selected" #extra>
          <NButton text type="primary" @click="select('')">返回证书树</NButton>
        </template>
      </NEmpty>
    </section>
  </div>
  <NModal
    :show="showEditor"
    preset="card"
    content-class="editor-body"
    :content-style="{ padding: 0 }"
    :class="['editor-modal', { compact: action === 'alias' }]"
    :title="editorTitle"
    :aria-label="editorTitle"
    role="dialog"
    aria-modal="true"
    :segmented="{ content: true }"
    :closable="!busy"
    :mask-closable="false"
    :close-on-esc="!busy"
    @update:show="
      (show) => {
        if (!show && !busy) returnTo()
      }
    "
  >
    <NAlert v-if="error" type="error" role="alert" closable @close="error = ''">{{ error }}</NAlert>
    <IssuerForm
      v-if="action === 'ca'"
      :issuers="inventory.Issuers"
      :busy="busy"
      :initial-parent="ca && !ca.Archived && !ca.Issue ? ca : undefined"
      @submit="saveCA"
      @cancel="returnTo()"
    />
    <NForm v-else-if="action === 'alias'" class="editor-form" @submit.prevent="saveAlias">
      <div class="editor-fields form">
        <NFormItem label="显示名称" :show-feedback="false">
          <NInput v-model:value="alias" placeholder="显示名称" :input-props="{ 'aria-label': '显示名称' }" />
        </NFormItem>
      </div>
      <div class="form-footer">
        <NButton :disabled="busy" @click="returnTo()">取消</NButton>
        <NButton type="primary" attr-type="submit" :loading="busy">保存名称</NButton>
      </div>
    </NForm>
    <MemberRenewal
      v-else-if="action === 'policy' && member"
      :key="selected"
      area="editor"
      :cluster="selectedCluster"
      :member="member"
      :role="kind"
      @address="openService"
      @cancel="returnTo()"
      @saved="
        (message) => {
          returnTo()
          notice = message
        }
      "
    />
    <MemberForm
      v-else-if="showEditor"
      :key="selected + '/' + action"
      :kind="formKind"
      :members="inventory.Members"
      :member="creating ? undefined : member"
      :initial-cluster="cluster?.ID"
      :initial-issuer="ca && !ca.Issue && !ca.Archived ? ca : undefined"
      :issuers="inventory.Issuers"
      :busy="busy"
      @address="openService"
      @submit="saveLeaf"
      @cancel="returnTo()"
    />
  </NModal>
  <SigningService
    v-if="serviceTarget === 'workspace' || externalService"
    :key="String(serviceTarget)"
    :external="externalService"
    @close="closeService"
  />
</template>

<style scoped>
.service-address {
  grid-column: 1 / -1;
}
</style>
