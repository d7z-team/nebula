<script setup lang="ts">
import type { Decision, MemberInput } from '../api'
import ValueList from './ValueList.vue'
import RecordTable from './RecordTable.vue'
defineProps<{ decision: Decision; change?: MemberInput; name: string }>()
</script>
<template>
  <div class="form">
    <dl>
      <dt>对象</dt>
      <dd>{{ name }}</dd>
      <dt>影响范围</dt>
      <dd>{{ decision.Affected.length }} 个对象</dd>
      <template v-if="change">
        <dt>签发者</dt>
        <dd>{{ change.Issuer }}</dd>
        <dt>证书名称</dt>
        <dd>{{ change.Name }}</dd>
        <dt>IPv4 主地址</dt>
        <dd>{{ change.IPv4 }}</dd>
        <dt>IPv6 主地址</dt>
        <dd>{{ change.IPv6 }}</dd>
        <dt>允许网段</dt>
        <dd><ValueList :values="change.Routes" /></dd>
        <dt>允许任播地址</dt>
        <dd><ValueList :values="change.VIPs" /></dd>
      </template>
      <template v-if="decision.RemovedRoutes?.length">
        <dt>停止宣告网段</dt>
        <dd><ValueList :values="decision.RemovedRoutes" /></dd>
      </template>
      <template v-if="decision.RemovedVIPs?.length">
        <dt>停止宣告任播地址</dt>
        <dd><ValueList :values="decision.RemovedVIPs" /></dd>
      </template>
    </dl>
    <details v-for="(serials, issuer) in decision.Versions" :key="issuer">
      <summary>
        {{ issuer }}（{{ serials.length }} 个版本{{ decision.External[issuer]?.length ? '，待外部名单' : '' }}）
      </summary>
      <ValueList :values="serials" />
    </details>
    <section v-if="decision.RemovedForwards?.length" class="form">
      <h3>停止集群监听</h3>
      <RecordTable label="停止集群监听" :columns="['协议', '监听地址', '目标地址']">
        <tr v-for="(rule, index) in decision.RemovedForwards" :key="index">
          <td>{{ rule.Protocol.toUpperCase() }}</td>
          <td>
            <code>{{ rule.Listen }}</code>
          </td>
          <td>
            <code>{{ rule.Target }}</code>
          </td>
        </tr>
      </RecordTable>
    </section>
    <p v-if="!change && decision.Target.Kind === 'identity'">根身份撤权可影响其他集群。</p>
    <p v-if="decision.Target.Kind === 'ca' && decision.Target.ID === 'root'">停用根信任需在验证端移除锚。</p>
  </div>
</template>
