<script setup lang="ts">
import { computed, ref, shallowRef, watch, h } from 'vue'
import { useRouter, useRoute } from 'vue-router'
import { certificatePage } from '../router'
import {
  NAlert,
  NButton,
  NModal,
  NFormItem,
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
import { unzipSync } from 'fflate'
import {
  json,
  request,
  send,
  type Credential,
  type Decision,
  type IssuerInput,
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
import RenewalSettings from '../components/RenewalSettings.vue'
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
const cluster = computed(() => inventory.value.Issuers.find((c) => c.ID === 'cluster'))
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
const kind = computed(() => selected.value.split('/')[0]),
  id = computed(() => selected.value.split('/')[1])
const ca = computed(() => (kind.value === 'ca' ? inventory.value.Issuers.find((c) => c.ID === id.value) : undefined))
const summary = computed(() =>
  kind.value !== 'ca' ? inventory.value.Members.find((m) => m.Peer === id.value) : undefined
)
const member = shallowRef<Member>()
watch(
  summary,
  async (row, _, invalidate) => {
    let active = true
    invalidate(() => {
      active = false
    })
    if (member.value?.Peer !== row?.Peer) member.value = undefined
    if (!row) return
    try {
      const details = await json<MemberDetails>('members/' + row.Peer)
      if (active) member.value = { ...row, ...details }
    } catch (e) {
      if (active) {
        member.value = undefined
        error.value = String(e)
      }
    }
  },
  { immediate: true }
)
const current = computed(() => ca.value || (kind.value === 'grant' ? member.value?.Grant : member.value?.Identity))
const deploymentIssue = computed(() => {
  const m = member.value
  if (!m?.Grant) return '尚未签发集群授权'
  if (m.Grant.RevokedBy)
    return m.Grant.RevokedBy + ' 的当前 CRL #' + m.Grant.RevokedCRL + ' 包含已吊销序列号 ' + m.Grant.RevokedSerial
  if (m.Identity.Archived || m.Identity.State === 'pending') return '节点身份' + labels[m.Identity.State]
  if (m.Grant.Archived || m.Grant.State === 'pending') return '集群授权' + labels[m.Grant.State]
  return m.ExportIssue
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
  inventory.value.Pending.filter((p) => p.Affected.some((t) => t.Kind + '/' + t.ID === selected.value))
)
function select(key: string, section = 'overview') {
  return router.push(certificatePage(key, section))
}
function openPanel(name: string) {
  return router.push(certificatePage(selected.value, tab.value, name))
}
function returnTo(key = selected.value, section = tab.value) {
  const location = certificatePage(key, section)
  if (router.options.history.state.back === router.resolve(location).fullPath) router.back()
  else void router.replace(location)
}
type Row = { key: string; parent: string; certificate: Credential; detail: string; search: string }
const rows = computed(() => {
  const list: Row[] = inventory.value.Issuers.map((c) => ({
    key: 'ca/' + c.ID,
    parent: c.Parent ? 'ca/' + c.Parent : '',
    certificate: c,
    detail: c.ID,
    search: c.ID
  }))
  for (const m of inventory.value.Members) {
    for (const [role, c, parent] of [
      ['grant', m.Grant, m.Issuer],
      ['identity', m.Identity, 'root']
    ] as const) {
      if (c)
        list.push({
          key: role + '/' + m.Peer,
          parent: 'ca/' + parent,
          certificate: c,
          detail: role === 'grant' ? m.Addresses.ipv4 : m.Peer.slice(0, 10),
          search: [m.Peer, m.Addresses.ipv4, m.Addresses.ipv6, ...(c.HistoryKeys || [])].join(' ')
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
function renderLabel({ option }: { option: TreeOption }) {
  return h('span', { class: 'tree-label', title: [option.label, option.detail].join(' · ') }, [
    h('span', option.label as string),
    h('small', labels[option.role as string] + ' · ' + option.detail)
  ])
}
const tab = computed(() => {
  const section = route.query.tab
  if (section === 'renewal' && (ca.value || summary.value)) return section
  if (ca.value && (section === 'crl' || section === 'children' || (section === 'defaults' && id.value === 'cluster')))
    return section
  if (summary.value && (section === 'history' || (section === 'deployment' && kind.value === 'grant'))) return section
  return 'overview'
})
const editors = computed<Record<string, string | false | undefined>>(() => {
  const row = byKey.value.get(selected.value)?.certificate
  const can = row?.Actions || []
  const rootActive = root.value && !root.value.Issue
  const clusterActive = cluster.value && !cluster.value.Issue
  return {
    ca: (!root.value || (cluster.value ? clusterActive : rootActive)) && '添加签发者',
    'new-identity': rootActive && '登记或签发身份',
    'new-pair': rootActive && clusterActive && '签发部署凭据',
    alias: row && '编辑显示名称',
    renew:
      can.includes('renew') && (row?.CanIssue ? (kind.value === 'grant' ? '续签授权' : '续签身份') : '导入签发结果'),
    grant: can.includes('grant') && '签发集群授权',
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
    if (bundle.value?.peer === id.value) return
    bundle.value = null
    const row = summary.value
    if (!row?.Grant) {
      error.value = '找不到此集群授权。'
      return
    }
    let active = true
    onCleanup(() => {
      active = false
    })
    try {
      const archive = await readBundle(await request('members/' + row.Peer + '/bundle'), row.Name)
      if (active) bundle.value = { ...archive, peer: row.Peer }
    } catch (e) {
      if (active) error.value = String(e)
    }
  },
  { immediate: true }
)

async function resumeIssuance() {
  const restored = await act(async () => {
    await request('workspace/resume-issuance', {})
    return sync()
  })
  if (restored) await select('ca/root')
}
async function saveCA(data: IssuerInput) {
  const saved = await act(async () => {
    await request('issuers', data)
    return sync()
  })
  if (saved) returnTo('ca/' + data.ID, 'overview')
}
async function saveLeaf(data: MemberInput) {
  if (action.value === 'change') return review(data)
  const fresh = creating.value,
    scope = formKind.value
  const result = await act(async () => {
    const response = await request(fresh ? 'members' : 'members/' + id.value + '/' + scope, data)
    const peer = response.headers.get('X-Nebula-Peer')!
    const archive =
      response.status === 204 ? null : await readBundle(response, data.Name || member.value?.Name || 'deployment')
    return { peer, archive }
  })
  if (!result) return
  const { peer, archive } = result
  const identity = scope === 'identity' || scope === 'reissue'
  const key = (identity ? 'identity/' : 'grant/') + peer
  if (archive) {
    await router.replace(certificatePage(key))
    bundle.value = { ...archive, peer }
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
  if (!fresh && scope === 'grant') notice.value = '授权已签发，原路径更新同权凭据后可重载。'
}
async function saveAlias() {
  const saved = await act(async () => {
    await request('alias/' + selected.value, { Name: alias.value }, 'PUT')
    return sync()
  })
  if (saved) returnTo()
}
function saveDeployment() {
  if (!deployment.value || deployment.value.invalid || !current.value?.Actions?.includes('edit-deployment')) return
  void act(async () => {
    await request('members/' + id.value + '/deployment', deployment.value!.values(), 'PUT')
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
  const target = { Kind: kind.value, ID: id.value },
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
              ? '授权已更新。安装部署包后，主地址、部署配置或 CRL 来源变更需重启；同址同配置可重载。'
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
        await request('history/' + selected.value + '/' + v.Serial + '?issuer=' + encodeURIComponent(v.Issuer), {})
        await sync()
        notice.value = '完整 CRL 已保存。'
      })
  })
}
function canSign(issuer: string) {
  return inventory.value.Issuers.find((i) => i.ID === issuer)?.CanIssue
}
</script>
<template>
  <div v-if="!showEditor && (error || notice)" class="workspace-status">
    <NAlert v-if="error" type="error" role="alert">{{ error }}</NAlert>
    <p v-if="notice" class="notice" role="status">{{ notice }}</p>
  </div>
  <header>
    <div class="workspace-heading">
      <h1>证书</h1>
      <span v-if="cluster" class="context">集群 · {{ cluster.Network }}</span>
    </div>
    <div v-if="action !== 'preview'" class="actions">
      <NButton v-if="editors.ca" secondary :disabled="busy" @click="openPanel('ca')">添加签发者</NButton>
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
        <NButton type="primary" :disabled="busy">添加证书</NButton>
      </NDropdown>
    </div>
  </header>
  <NAlert v-if="root?.Archived" type="warning" title="工作目录已归档">
    可恢复随工作目录归档的签发者。已单独退役的 CA 和归档成员保留原状态。
    <NButton :disabled="busy" @click="resumeIssuance">恢复工作目录签发</NButton>
  </NAlert>
  <template v-if="action === 'preview'">
    <BundlePreview v-if="bundle" :bundle="bundle" @close="returnTo()" />
    <div v-else class="card form">
      <p v-if="!error" role="status">正在读取部署包…</p>
      <NButton secondary @click="returnTo()">关闭预览</NButton>
    </div>
  </template>
  <section v-else-if="!rows.length" class="card empty-workspace">
    <NEmpty description="尚无签发者" />
  </section>
  <div v-else class="workbench" :class="{ chosen: !!current }">
    <section class="card picker">
      <NInput placeholder="名称、IP、指纹或序列号" clearable v-model:value="query" />
      <div class="filters">
        <NSelect
          aria-label="证书类型"
          v-model:value="roleFilter"
          :options="[
            { value: '', label: '全部类型' },
            ...['root', 'cluster', 'site', 'identity', 'grant'].map((value) => ({ value, label: labels[value] }))
          ]"
        />
        <NSelect
          aria-label="证书状态"
          v-model:value="statusFilter"
          :options="[
            { value: 'current', label: '活动目录' },
            { value: 'all', label: '全部状态' },
            ...['archived', 'revoked', 'expiring', 'expired', 'pending'].map((value) => ({
              value,
              label: labels[value]
            }))
          ]"
        />
      </div>
      <NTree
        v-if="tree.length"
        :key="[query, roleFilter, statusFilter].join('/')"
        ellipsis
        virtual-scroll
        :data="tree"
        :selected-keys="[selected]"
        :render-label="renderLabel"
        :node-props="
          ({ option }) => ({
            role: 'treeitem',
            'aria-label': option.label + ' ' + labels[option.role as string] + ' ' + option.detail
          })
        "
        default-expand-all
        block-line
        :cancelable="false"
        @update:selected-keys="(k) => k.length && select(String(k[0]))"
      />
      <NEmpty v-else description="没有匹配的证书" />
    </section>
    <section v-if="current" :key="selected" class="card detail">
      <NButton class="back-tree" text @click="select('')">返回证书树</NButton>
      <div class="card-title">
        <h2>
          <span>{{ current.Name }}</span>
          <NTag size="small">{{ labels[current.Role] }}</NTag>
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
          <NButton v-if="kind === 'grant' && member && !member.ExportIssue" secondary @click="openPanel('preview')">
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
            <NButton secondary>更多</NButton>
          </NDropdown>
        </div>
      </div>
      <p v-if="current.Issue && !current.RevokedBy" class="notice">{{ current.Issue }}</p>
      <RecordTable
        v-for="w in pendingList"
        :key="w.Token"
        label="吊销进度"
        :columns="['签发者', '状态', '清单或待撤销序列号']"
      >
        <tr v-for="(number, issuer) in w.Signed" :key="issuer">
          <td>{{ issuer }}</td>
          <td>已签署</td>
          <td>CRL #{{ number }}</td>
        </tr>
        <tr v-for="(serials, issuer) in w.External" :key="issuer">
          <td>{{ issuer }}</td>
          <td>待外部名单</td>
          <td><ValueList :values="serials" /></td>
        </tr>
      </RecordTable>
      <NTabs :value="tab" type="line" @update:value="(section) => select(selected, section)">
        <NTabPane name="overview" tab="概览">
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
                      await request('history/identity/' + id + '/' + member!.Identity.Serial + '?issuer=root')
                    ).blob(),
                    'node.pem'
                  )
                )
              "
            >
              导出身份 PEM
            </NButton>
            <NButton
              v-if="kind === 'grant' && editors.renew"
              text
              type="primary"
              size="small"
              @click="
                act(async () => saveFile(await (await request('members/' + id + '/grant.pem')).blob(), 'grant.pem'))
              "
            >
              导出授权 PEM
            </NButton>
          </div>
          <dl>
            <template v-if="current.RevokedBy">
              <dt>撤权签发者</dt>
              <dd>{{ current.RevokedBy }}</dd>
              <dt>当前撤权清单</dt>
              <dd>#{{ current.RevokedCRL }}</dd>
              <dt>被撤销的序列号</dt>
              <dd>
                <code>{{ current.RevokedSerial }}</code>
              </dd>
            </template>
            <dt>签名主题</dt>
            <dd>{{ current.Subject }}</dd>
            <dt>直属签发者</dt>
            <dd>{{ ca ? ca.Parent || '自签根' : kind === 'identity' ? 'root' : member?.Issuer }}</dd>
            <dt>有效至</dt>
            <dd>{{ date(current.Expires) }}</dd>
            <dt>序列号</dt>
            <dd class="serial">{{ current.Serial }}</dd>
            <dt>DER SHA-256</dt>
            <dd class="copy-field">
              <code>{{ current.Fingerprint }}</code>
              <NButton text @click="act(() => clipboard.writeText(current!.Fingerprint))">复制</NButton>
            </dd>
            <template v-if="ca">
              <dt>签发方式</dt>
              <dd>{{ ca.CanIssue ? '本机签发' : '外部签发' }}</dd>
              <template v-if="ca.Parent">
                <dt>成员网段</dt>
                <dd><ValueList :values="ca.Prefixes" /></dd>
                <dt>可委派的路由网段</dt>
                <dd><ValueList :values="ca.Routes" /></dd>
                <dt>任播池</dt>
                <dd><ValueList :values="ca.Pools" /></dd>
                <template v-if="ca.ID !== 'cluster'">
                  <dt>上级委派范围</dt>
                  <dd><ValueList :values="inventory.Issuers.find((i) => i.ID === ca?.Parent)?.Routes" /></dd>
                </template>
              </template>
              <dt>本地 CRL</dt>
              <dd>#{{ ca.Number }}</dd>
              <dt>名单下次更新</dt>
              <dd>{{ date(ca.NextUpdate) }}</dd>
            </template>
            <template v-if="member">
              <dt>PeerID</dt>
              <dd class="copy-field">
                <code>{{ member.Peer }}</code>
                <NButton
                  v-if="kind === 'identity'"
                  text
                  @click="
                    act(async () => {
                      await clipboard.writeText('revocation:\n  deny_peers:\n    - ' + member!.Peer)
                      notice = '已复制本地拒绝配置。'
                    })
                  "
                >
                  复制拒绝配置
                </NButton>
              </dd>
              <template v-if="kind === 'grant'">
                <dt>IPv4 主地址</dt>
                <dd>
                  <code>{{ member.Addresses.ipv4 }}</code>
                </dd>
                <dt>IPv6 主地址</dt>
                <dd>
                  <code>{{ member.Addresses.ipv6 }}</code>
                </dd>
                <dt>授权路由网段</dt>
                <dd><ValueList :values="member.Routes" /></dd>
                <dt>证书允许任播</dt>
                <dd><ValueList :values="member.VIPs" /></dd>
              </template>
              <dt>同钥证书</dt>
              <dd>
                <NButton
                  v-if="member.Grant || kind === 'grant'"
                  text
                  type="primary"
                  @click="select((kind === 'grant' ? 'identity/' : 'grant/') + id)"
                >
                  {{ kind === 'grant' ? '查看节点身份' : '查看集群授权' }}
                </NButton>
                <span v-else>尚未签发授权</span>
              </dd>
            </template>
          </dl>
          <p v-if="kind === 'grant' && member?.ExportIssue" class="notice">部署包不可导出：{{ deploymentIssue }}</p>
        </NTabPane>
        <NTabPane name="renewal" tab="在线续约">
          <RenewalSettings
            v-if="ca || member"
            :ca="ca"
            :member="member"
            :role="kind === 'grant' ? 'grant' : 'identity'"
          />
        </NTabPane>
        <NTabPane v-if="ca" name="children" tab="已签发">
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
        <NTabPane v-if="ca?.ID === 'cluster'" name="defaults" tab="部署默认值"><ClusterDefaults :ca="ca" /></NTabPane>
        <NTabPane v-if="ca" name="crl" tab="吊销清单"><IssuerLists :ca="ca" /></NTabPane>
        <NTabPane v-if="kind === 'grant' && member" name="deployment" tab="部署配置">
          <NForm
            class="form"
            :disabled="busy || !current.Actions?.includes('edit-deployment')"
            @submit.prevent="saveDeployment"
          >
            <fieldset :disabled="busy || !current.Actions?.includes('edit-deployment')">
              <DeploymentFields
                ref="deployment"
                :initial="member.Settings"
                :archived-peers="current.Archived ? member.Settings.StaticPeers || [] : undefined"
                :coverage="member.ExtraIssuers"
                :members="inventory.Members"
                :issuers="inventory.Issuers"
                :issuer="member.Issuer"
                :primary-addresses="[member.Addresses.ipv4, member.Addresses.ipv6]"
                :routes="member.Routes || []"
                :vips="member.VIPs || []"
              />
            </fieldset>
            <div v-if="current.Actions?.includes('edit-deployment')" class="form-footer">
              <NButton type="primary" attr-type="submit" :disabled="busy || deployment?.invalid">保存部署配置</NButton>
            </div>
          </NForm>
          <section v-if="member.CRLs?.length" class="record-section">
            <h3>已保存的吊销名单来源</h3>
            <RecordTable label="已保存的吊销名单来源" :columns="['签发者', '订阅范围', '访问网络', '下载地址']">
              <tr v-for="source in member.CRLs" :key="source.ID">
                <td>
                  <NButton
                    text
                    type="primary"
                    class="record-link"
                    :aria-label="'查看 ' + source.ID + ' 的吊销清单'"
                    @click="select('ca/' + source.ID, 'crl')"
                  >
                    {{ source.ID }}
                  </NButton>
                </td>
                <td>{{ source.OnPath ? '本节点签发链' : '额外订阅' }}</td>
                <td>{{ source.URL ? (source.Via === 'mesh' ? '集群网络' : '宿主网络') : '—' }}</td>
                <td>{{ source.URL || '待配置' }}</td>
              </tr>
            </RecordTable>
          </section>
        </NTabPane>
        <NTabPane v-if="member" name="history" tab="签发历史">
          <RecordTable
            v-if="history.length"
            label="签发历史"
            :columns="['版本', '签发者 / 序列号', '有效期', '吊销记录', '操作']"
          >
            <tr v-for="v in [...history].reverse()" :key="v.Issuer + '/' + v.Serial">
              <td>
                {{
                  v.Serial === current.Serial && v.Issuer === (kind === 'identity' ? 'root' : member.Issuer)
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
                  当前 CRL #{{ v.CRL }}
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
                              'history/' + selected + '/' + v.Serial + '?issuer=' + encodeURIComponent(v.Issuer)
                            )
                          ).blob(),
                          'certificate.pem'
                        )
                      )
                    "
                  >
                    导出 PEM
                  </NButton>
                  <NButton v-if="!v.RevokedAt && canSign(v.Issuer)" text size="small" type="error" @click="revoke(v)">
                    吊销此版本
                  </NButton>
                  <NButton v-else-if="!v.RevokedAt" text size="small" @click="select('ca/' + v.Issuer, 'crl')">
                    导入外部 CRL
                  </NButton>
                </div>
              </td>
            </tr>
          </RecordTable>
          <NEmpty v-else description="暂无签发记录" />
        </NTabPane>
      </NTabs>
    </section>
    <NEmpty v-else class="choose" :description="selected && !byKey.has(selected) ? '找不到此证书' : '选择证书'" />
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
    <MemberForm
      v-else-if="showEditor"
      :key="selected + '/' + action"
      :kind="formKind"
      :members="inventory.Members"
      :member="creating ? undefined : member"
      :initial-issuer="ca && !ca.Issue && ca.ID !== 'root' ? ca.ID : undefined"
      :issuers="inventory.Issuers"
      :busy="busy"
      @submit="saveLeaf"
      @cancel="returnTo()"
    />
  </NModal>
</template>
