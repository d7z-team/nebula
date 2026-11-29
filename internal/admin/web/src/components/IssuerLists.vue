<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { NAlert, NButton, NCollapse, NCollapseItem, NForm, NFormItem, NInput, useDialog } from 'naive-ui'
import { date, saveFile } from '../forms'
import { operationError, json, request, type Issuer } from '../api'
import { act, busy, error, inventory, notice, sync } from '../workspace'
import RecordTable from './RecordTable.vue'
import ValueList from './ValueList.vue'
import CredentialFile from './CredentialFile.vue'
const props = defineProps<{ ca: Issuer }>()
const query = ref(''),
  serial = ref(''),
  crl = ref(''),
  dialog = useDialog()
const path = 'issuers/' + props.ca.ID
const revoked = ref<string[]>()
const deployments = computed(() =>
  (props.ca.Deployments || []).flatMap((t) => {
    const member = inventory.value.Members.find((m) => m.Peer === t.ID)
    const membership = member?.Memberships?.find((m) => m.Cluster === t.Cluster)
    return membership ? [{ ...membership, Peer: t.ID }] : []
  })
)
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
      if (active) error.value = operationError(e)
    }
  },
  { immediate: true }
)
function publish(importing = false) {
  const n = serial.value.trim()
  const send = () =>
    act(async () => {
      await request(path + '/crl', importing ? { CRL: crl.value } : { Serial: n })
      serial.value = ''
      crl.value = ''
      await sync()
      notice.value = '吊销清单已更新。'
    })
  if (n && !importing)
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
      <h3>当前吊销清单</h3>
      <dl>
        <dt>清单编号</dt>
        <dd>#{{ ca.Number }}</dd>
        <dt>签署时间</dt>
        <dd>{{ date(ca.From) }}</dd>
        <dt>清单有效至</dt>
        <dd>{{ date(ca.NextUpdate) }}</dd>
      </dl>
      <NFormItem label="查询证书序列号" :show-feedback="false">
        <NInput
          v-model:value="query"
          clearable
          placeholder="十进制序列号"
          :input-props="{ 'aria-label': '查询证书序列号' }"
        />
      </NFormItem>
      <NAlert v-if="query.trim() && revoked" :type="revoked.includes(query.trim()) ? 'warning' : 'info'">
        <span role="status">
          {{
            !/^[1-9][0-9]*$/.test(query.trim())
              ? '请输入正十进制序列号。'
              : revoked.includes(query.trim())
                ? '已列入此名单'
                : '未列入此名单'
          }}
        </span>
      </NAlert>
      <NAlert v-if="Date.now() >= Date.parse(ca.NextUpdate)" type="warning">本地名单已到期</NAlert>
    </section>
    <NForm v-if="ca.CanIssue" class="record-section" @submit.prevent="publish()">
      <NFormItem label="按序列号吊销" :show-feedback="false">
        <NInput
          v-model:value="serial"
          placeholder="十进制序列号"
          :input-props="{ 'aria-label': '待吊销序列号', pattern: '[1-9][0-9]*' }"
        />
      </NFormItem>
      <div class="form-footer">
        <NButton attr-type="submit" :disabled="busy">{{ serial ? '吊销此版本' : '刷新名单' }}</NButton>
      </div>
    </NForm>
    <NCollapse>
      <NCollapseItem v-if="revoked?.length" :title="'已撤销序列号（' + revoked.length + '）'" name="serials">
        <ValueList :values="revoked" />
      </NCollapseItem>
      <NCollapseItem title="离线交接" name="file">
        <NForm class="form" @submit.prevent="publish(true)">
          <CredentialFile label="外部签发的完整吊销清单" crl v-model="crl" />
          <div class="form-footer">
            <NButton
              text
              type="primary"
              @click="act(async () => saveFile(await (await request(path + '/list.crl')).blob(), ca.ID + '.crl'))"
            >
              导出清单
            </NButton>
            <NButton attr-type="submit" :disabled="busy || !crl">导入清单</NButton>
          </div>
        </NForm>
      </NCollapseItem>
      <NCollapseItem v-if="deployments.length" :title="'关联部署（' + deployments.length + '）'" name="deployments">
        <RecordTable label="使用此清单的部署" :columns="['节点名称', '集群', '节点 ID']">
          <tr v-for="m in deployments" :key="m.Peer + '/' + m.Cluster">
            <td>{{ m.Grant.Name }}</td>
            <td>{{ m.Cluster }}</td>
            <td>
              <code>{{ m.Peer }}</code>
            </td>
          </tr>
        </RecordTable>
      </NCollapseItem>
    </NCollapse>
  </div>
</template>
<style scoped>
.issuer-lists {
  container-type: inline-size;
  gap: var(--section-gap);
}
</style>
