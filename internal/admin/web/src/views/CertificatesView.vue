<script setup lang="ts">
import { computed, ref, shallowRef, watch, h } from 'vue'
import { useRoute } from 'vue-router'
import {
  NButton,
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
import IssuerLists from '../components/IssuerLists.vue'
import ValueList from '../components/ValueList.vue'
import RecordTable from '../components/RecordTable.vue'
import DecisionImpact from '../components/DecisionImpact.vue'
const bundle = shallowRef<Bundle | null>(null)
const clipboard = navigator.clipboard
const route = useRoute(),
  dialog = useDialog()
const cluster = computed(() => inventory.value.Issuers.find((c) => c.ID === 'cluster'))
const selected = ref(String(route.query.selected || '')),
  editor = ref(''),
  query = ref(''),
  roleFilter = ref(''),
  statusFilter = ref('current'),
  tab = ref('overview'),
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
const creating = computed(() => editor.value.startsWith('new-'))
const formKind = computed(
  () => editor.value.replace('new-', '') as 'identity' | 'grant' | 'pair' | 'change' | 'readmit' | 'reissue'
)
const formIssuers = computed(() => inventory.value.Issuers)
const pendingList = computed(() =>
  inventory.value.Pending.filter((p) => p.Affected.some((t) => t.Kind + '/' + t.ID === selected.value))
)
watch(
  () => route.query.selected,
  (v) => {
    bundle.value = null
    select(String(v || ''))
  }
)
watch(current, (c) => (alias.value = c?.Name || ''), { immediate: true })
function select(key: string, section = 'overview') {
  selected.value = key
  tab.value = section
  editor.value = ''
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
async function preview(response: Response, name: string) {
  const blob = await response.blob()
  const files = unzipSync(new Uint8Array(await blob.arrayBuffer()))
  bundle.value = { blob, files, name }
}
function saveCA(data: IssuerInput) {
  void act(async () => {
    await request('issuers', data)
    await sync()
    select('ca/' + data.ID)
  })
}
function saveLeaf(data: MemberInput) {
  if (editor.value === 'change') {
    void review(data)
    return
  }
  void act(async () => {
    const fresh = creating.value,
      scope = formKind.value
    const resp = await request(fresh ? 'members' : 'members/' + id.value + '/' + scope, data)
    const next = resp.headers.get('X-Nebula-Peer')
    if (resp.status !== 204) await preview(resp, data.Name || member.value?.Name || 'deployment')
    await sync()
    if (next) select((scope === 'identity' || scope === 'reissue' ? 'identity' : 'grant') + '/' + next)
    else editor.value = ''
    if (next && (scope === 'identity' || scope === 'reissue')) {
      const operation = fresh ? '身份已登记' : scope === 'reissue' ? '身份已重新签发' : '身份已续签'
      notice.value =
        operation + '，有效至 ' + date(inventory.value.Members.find((m) => m.Peer === next)?.Identity.Expires) + '。'
    }
    if (scope === 'readmit') notice.value = '新集群授权已签发。'
    if (!fresh && scope === 'grant') notice.value = '授权已签发，原路径更新同权凭据后可重载。'
  })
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
      ca: ca.value?.ID === 'root' ? '归档工作目录' : '吊销并停用 CA',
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
        try {
          const res = await fetch('/api/decisions', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ ...target, Change: change, Token: w.Token })
          })
          if (res.status === 409) {
            const latest = await res.json()
            show(latest)
            return
          }
          if (!res.ok) throw new Error(await res.text())
          const result: Decision = await res.json()
          await sync()
          editor.value = ''
          notice.value = !result.Completed
            ? '待外部签发者更新名单。'
            : change
              ? '授权已更新。安装部署包后，主地址、部署配置或 CRL 来源变更需重启；同址同配置可重载。'
              : '变更已保存。'
        } catch (e) {
          error.value = String(e)
        }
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
const usable = computed(() => !!current.value?.Actions?.includes('renew'))
</script>
<template>
  <header>
    <div class="workspace-heading">
      <h1>证书</h1>
      <span v-if="cluster" class="context">集群 · {{ cluster.Network }}</span>
    </div>
    <div v-if="!bundle && !editor" class="actions">
      <NButton secondary :disabled="busy" @click="editor = 'ca'">添加签发者</NButton>
      <NDropdown
        v-if="inventory.Issuers.some((c) => c.ID === 'root' && !c.Archived)"
        trigger="click"
        :options="[
          { key: 'new-identity', label: '登记或签发身份' },
          {
            key: 'new-pair',
            label: '签发部署凭据',
            disabled: !inventory.Issuers.some((c) => c.ID === 'cluster' && !c.Archived)
          }
        ]"
        @select="(v) => (editor = v)"
      >
        <NButton type="primary">添加证书</NButton>
      </NDropdown>
    </div>
  </header>
  <BundlePreview v-if="bundle" :bundle="bundle" @close="bundle = null" />
  <IssuerForm v-else-if="editor === 'ca'" :issuers="formIssuers" :busy="busy" @submit="saveCA" @cancel="editor = ''" />
  <MemberForm
    v-else-if="editor && editor !== 'alias'"
    :key="editor"
    :kind="formKind"
    :member="creating ? undefined : member"
    :initial-issuer="ca?.ID !== 'root' ? ca?.ID : undefined"
    :issuers="formIssuers"
    :busy="busy"
    @submit="saveLeaf"
    @cancel="editor = ''"
  />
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
          <NButton v-if="current.Actions?.includes('reissue')" secondary @click="editor = 'reissue'">
            重新核验并签发身份
          </NButton>
          <NButton v-if="current.Actions?.includes('readmit')" type="primary" @click="editor = 'readmit'">
            重新授权加入集群
          </NButton>
          <NButton
            v-if="member && usable"
            :type="current.Actions?.some((a) => a === 'readmit' || a === 'grant') ? 'default' : 'primary'"
            @click="editor = kind"
          >
            {{ current.CanIssue ? (kind === 'grant' ? '续签授权' : '续签身份') : '导入签发结果' }}
          </NButton>
          <NButton v-if="member && current.Actions?.includes('grant')" type="primary" @click="editor = 'grant'">
            签发集群授权
          </NButton>
          <NButton
            v-if="kind === 'grant' && member && !member.ExportIssue"
            secondary
            @click="act(async () => preview(await request('members/' + id + '/bundle'), member!.Name))"
          >
            预览部署包
          </NButton>
          <NDropdown
            trigger="click"
            :options="[
              ...(current.Actions?.includes('replace') ? [{ key: 'change', label: '修改授权' }] : []),
              { key: 'alias', label: '编辑显示名称' },
              { type: 'divider', key: 'divider' },
              { key: 'delete', label: decisionTitle, disabled: !current.Actions?.includes('retire') }
            ]"
            @select="(k) => (k === 'delete' ? review() : (editor = k))"
          >
            <NButton secondary>更多</NButton>
          </NDropdown>
        </div>
      </div>
      <form
        v-if="editor === 'alias'"
        class="actions"
        @submit.prevent="
          act(async () => {
            await request('alias/' + selected, { Name: alias }, 'PUT')
            await sync()
            editor = ''
          })
        "
      >
        <NInput v-model:value="alias" placeholder="显示名称" />
        <NButton attr-type="submit">保存名称</NButton>
        <NButton text @click="editor = ''">取消</NButton>
      </form>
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
      <NTabs v-model:value="tab" type="line">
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
              v-if="kind === 'grant' && usable"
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
                <dt>{{ ca.ID === 'cluster' ? '集群允许的下游网段' : '本站点可签发的下游网段' }}</dt>
                <dd><ValueList :values="ca.Routes" /></dd>
                <dt>任播池</dt>
                <dd><ValueList :values="ca.Pools" /></dd>
                <template v-if="ca.ID !== 'cluster'">
                  <dt>上级允许的下游网段</dt>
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
                <dt>证书允许网段</dt>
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
        <NTabPane v-if="ca" name="crl" tab="吊销清单"><IssuerLists :key="ca.ID" :ca="ca" /></NTabPane>
        <NTabPane v-if="kind === 'grant' && member" name="deployment" tab="部署配置">
          <NForm
            class="form"
            :disabled="busy || !current.Actions?.includes('edit-deployment')"
            @submit.prevent="saveDeployment"
          >
            <DeploymentFields
              ref="deployment"
              :initial="member.Settings"
              :archived-peers="current.Archived ? member.Settings.StaticPeers || [] : undefined"
              :coverage="member.ExtraIssuers"
              :issuers="inventory.Issuers"
              :issuer="member.Issuer"
              :primary-addresses="[member.Addresses.ipv4, member.Addresses.ipv6]"
              :routes="member.Routes || []"
              :vips="member.VIPs || []"
            />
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
    <NEmpty v-else-if="rows.length" class="choose" description="选择证书" />
  </div>
</template>
