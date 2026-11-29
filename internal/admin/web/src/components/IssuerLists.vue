<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { NButton, NCheckbox, NFormItem, NInput, NSelect, useDialog } from 'naive-ui'
import { date, saveFile } from '../forms'
import { json, request, type Issuer } from '../api'
import { act, busy, error, inventory, notice, sync, update } from '../workspace'
import RecordTable from './RecordTable.vue'
import ValueList from './ValueList.vue'
import CredentialFile from './CredentialFile.vue'
const props = defineProps<{ ca: Issuer }>()
const query = ref(''),
  url = ref(props.ca.URL),
  via = ref(props.ca.Via || 'host'),
  syncCRL = ref(props.ca.SyncCRL),
  serial = ref(''),
  crl = ref(''),
  dialog = useDialog()
const path = 'issuers/' + props.ca.ID
const sourceURL = computed(() => url.value.trim())
const canSync = computed(() => !!sourceURL.value && via.value === 'host' && !props.ca.CanIssue && !props.ca.Archived)
const revoked = ref<string[]>()
const showSerials = ref(false)
const showDeployments = ref(false)
const deployments = computed(() => {
  const peers = new Set(props.ca.Deployments)
  return inventory.value.Members.filter((m) => peers.has(m.Peer))
})
watch(
  () => props.ca.Number,
  async (_, __, invalidate) => {
    let active = true
    invalidate(() => {
      active = false
    })
    revoked.value = undefined
    try {
      const serials = await json<string[] | null>(path + '/revoked')
      if (active) revoked.value = serials || []
    } catch (e) {
      if (active) error.value = String(e)
    }
  },
  { immediate: true }
)
function publish() {
  const n = serial.value.trim()
  const send = () =>
    act(async () => {
      await request(path + '/crl', crl.value ? { CRL: crl.value } : { Serial: n })
      serial.value = ''
      crl.value = ''
      await sync()
      notice.value = '完整 CRL 已保存。'
    })
  if (n && !crl.value)
    dialog.warning({
      title: '吊销此版本',
      content: props.ca.Name + ' · ' + n,
      positiveText: '确认吊销',
      negativeText: '取消',
      onPositiveClick: send
    })
  else void send()
}
</script>
<template>
  <div class="form issuer-lists">
    <section class="record-section">
      <div class="section-heading">
        <h3>当前吊销清单</h3>
        <NButton
          text
          type="primary"
          @click="act(async () => saveFile(await (await request(path + '/list.crl')).blob(), ca.ID + '.crl'))"
        >
          导出当前 CRL
        </NButton>
      </div>
      <dl>
        <dt>本地 CRL</dt>
        <dd>#{{ ca.Number }}</dd>
        <dt>签署时间</dt>
        <dd>{{ date(ca.From) }}</dd>
        <dt>下次更新</dt>
        <dd>{{ date(ca.NextUpdate) }}</dd>
      </dl>
      <label>
        查询本 CA 签发的证书序列号
        <NInput
          v-model:value="query"
          clearable
          placeholder="十进制序列号"
          :input-props="{ 'aria-label': '查询证书序列号' }"
        />
      </label>
      <p v-if="query.trim() && revoked" role="status">
        {{
          !/^[1-9][0-9]*$/.test(query.trim())
            ? '请输入正十进制序列号。'
            : (revoked?.includes(query.trim()) ? '已列入' : '未列入') +
              ' ' +
              ca.ID +
              ' 的第 ' +
              ca.Number +
              ' 号名单；有效至 ' +
              date(ca.NextUpdate) +
              '。'
        }}
        <span v-if="Date.now() >= Date.parse(ca.NextUpdate)">本地名单已到期，请更新后复查。</span>
      </p>
      <details v-if="revoked" @toggle="showSerials = ($event.currentTarget as HTMLDetailsElement).open">
        <summary>已撤销序列号（{{ revoked?.length || 0 }}）</summary>
        <ValueList v-if="showSerials" :values="revoked" />
      </details>
    </section>
    <form class="record-section" @submit.prevent="publish">
      <h3>更新吊销清单</h3>
      <label v-if="ca.CanIssue">
        手工录入序列号
        <NInput v-model:value="serial" placeholder="十进制，留空刷新名单" :input-props="{ pattern: '[1-9][0-9]*' }" />
      </label>
      <CredentialFile label="外部完整 CRL" crl v-model="crl" />
      <div class="form-footer">
        <NButton attr-type="submit" :disabled="busy || (!ca.CanIssue && !crl)">
          {{ crl ? '导入 CRL' : serial ? '吊销此版本' : '刷新名单' }}
        </NButton>
      </div>
    </form>
    <form
      class="record-section"
      @submit.prevent="
        update(
          path + '/source',
          { URL: sourceURL, Via: sourceURL ? via : '', SyncCRL: canSync && syncCRL },
          '名单下载设置已保存。'
        )
      "
    >
      <h3>名单下载设置</h3>
      <div class="grid">
        <NFormItem label="吊销名单下载地址（可选）" :show-feedback="false">
          <NInput
            v-model:value="url"
            placeholder="留空时节点默认不订阅"
            :input-props="{ type: 'url', 'aria-label': '吊销名单下载地址' }"
          />
        </NFormItem>
        <NFormItem v-if="sourceURL" label="访问网络" :show-feedback="false">
          <NSelect
            aria-label="拉取网络"
            v-model:value="via"
            :options="[
              { value: 'host', label: '宿主网络' },
              { value: 'mesh', label: '集群网络（补充签发者）', disabled: ca.ID === 'root' || ca.ID === 'cluster' }
            ]"
          />
        </NFormItem>
      </div>
      <NCheckbox v-if="canSync" v-model:checked="syncCRL">在线签发服务同步此名单</NCheckbox>
      <details @toggle="showDeployments = ($event.currentTarget as HTMLDetailsElement).open">
        <summary>受此设置影响的部署（{{ ca.Deployments?.length || 0 }}）</summary>
        <template v-if="showDeployments">
          <RecordTable v-if="deployments.length" label="引用部署" :columns="['节点名称', 'PeerID']">
            <tr v-for="m in deployments" :key="m.Peer">
              <td>{{ m.Name }}</td>
              <td>
                <code>{{ m.Peer }}</code>
              </td>
            </tr>
          </RecordTable>
          <span v-else>暂无引用部署</span>
        </template>
      </details>
      <div class="form-footer">
        <NButton type="primary" attr-type="submit" :disabled="busy">保存名单下载设置</NButton>
      </div>
    </form>
  </div>
</template>
<style scoped>
.issuer-lists {
  container-type: inline-size;
  gap: var(--section-gap);
}
</style>
