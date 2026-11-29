<script setup lang="ts">
import { NButton, NTree, type TreeOption } from 'naive-ui'
import { computed, defineAsyncComponent, ref, watch } from 'vue'
import ValueList from './ValueList.vue'
import { date, saveFile } from '../forms'
import type { Bundle } from '../workspace'
import { json, type Certificate } from '../api'
const CodeViewer = defineAsyncComponent(() => import('./CodeViewer.vue'))
const props = defineProps<{ bundle: Bundle }>()
defineEmits<{ close: [] }>()
const path = ref('node.yml'),
  raw = ref(false),
  certs = ref<Certificate[]>([]),
  error = ref('')
const files = computed(() => props.bundle.files)
const tree = computed<TreeOption[]>(() => {
  const roots: TreeOption[] = [],
    dirs = new Map<string, TreeOption[]>()
  for (const key of Object.keys(files.value).sort()) {
    const slash = key.indexOf('/')
    if (slash < 0) {
      roots.push({ key, label: key })
      continue
    }
    const dir = key.slice(0, slash)
    let children = dirs.get(dir)
    if (!children) {
      children = []
      dirs.set(dir, children)
    }
    children.push({ key, label: key.slice(slash + 1) })
  }
  for (const [key, children] of dirs) roots.push({ key, label: key + '/', children, selectable: false })
  return roots
})
const decoder = new TextDecoder()
const certificate = computed(() => path.value.endsWith('.pem'))
watch(
  path,
  async (p, _, onCleanup) => {
    raw.value = false
    certs.value = []
    error.value = ''
    let current = true
    onCleanup(() => {
      current = false
    })
    if (!certificate.value) return
    try {
      const chain = await json<Certificate[]>('inspect/cert', files.value[p])
      if (current) certs.value = chain
    } catch (e) {
      if (current) error.value = String(e)
    }
  },
  { immediate: true }
)
</script>
<template>
  <section class="card preview">
    <div class="card-title">
      <div>
        <h2>部署包预览</h2>
        <p>{{ bundle.name }}.zip</p>
      </div>
      <div class="actions">
        <NButton type="primary" @click="saveFile(bundle.blob, bundle.name + '.zip')">导出 ZIP</NButton>
        <NButton secondary @click="$emit('close')">关闭预览</NButton>
      </div>
    </div>
    <p v-if="files['pki/node.key']" class="notice">节点私钥仅随首次部署包交付。</p>
    <p v-else>部署时请配套使用原节点私钥。</p>
    <div class="explorer">
      <div class="file-tree">
        <NTree
          role="tree"
          aria-label="部署文件"
          :node-props="({ option }) => ({ role: 'treeitem', 'aria-selected': option.key === path })"
          :data="tree"
          :selected-keys="[path]"
          default-expand-all
          block-line
          :cancelable="false"
          @update:selected-keys="
            (keys) => {
              if (keys.length) path = String(keys[0])
            }
          "
        />
      </div>
      <section class="file-detail">
        <div class="card-title">
          <strong>{{ path }}</strong>
          <NButton v-if="path.endsWith('.key')" text type="primary" @click="raw = !raw">
            {{ raw ? '隐藏私钥' : '显示私钥' }}
          </NButton>
          <NButton text type="primary" v-if="certificate" @click="raw = !raw">
            {{ raw ? '证书详情' : '查看 PEM' }}
          </NButton>
        </div>
        <p v-if="error" role="alert">{{ error }}</p>
        <p v-if="path.endsWith('.key') && !raw">此文件包含节点私钥。</p>
        <CodeViewer
          v-else-if="!certificate || raw"
          :text="decoder.decode(files[path])"
          :language="path.endsWith('.yml') ? 'yaml' : 'plaintext'"
        />
        <template v-else>
          <article class="cert" v-for="c in certs" :key="c.Fingerprint">
            <h3>{{ c.Subject || '节点身份证书' }}</h3>
            <dl>
              <dt>签发者</dt>
              <dd>{{ c.Issuer }}</dd>
              <dt>证书 DER SHA-256</dt>
              <dd>
                <code>{{ c.Fingerprint }}</code>
              </dd>
              <dt>序列号</dt>
              <dd>{{ c.Serial }}</dd>
              <dt>有效期</dt>
              <dd>{{ date(c.From) }} — {{ date(c.Until) }}</dd>
              <dt v-if="c.Addresses?.length">主地址</dt>
              <dd v-if="c.Addresses?.length"><ValueList :values="c.Addresses" /></dd>
              <dt v-if="c.Prefixes?.length">签发网段</dt>
              <dd v-if="c.Prefixes?.length"><ValueList :values="c.Prefixes" /></dd>
              <template v-if="c.Scope">
                <dt>网络</dt>
                <dd>{{ c.Scope.Network }}</dd>
                <template v-if="c.Scope.RoutedPrefixes?.length">
                  <dt>{{ c.Prefixes?.length ? '可委派的路由网段' : '授权路由网段' }}</dt>
                  <dd><ValueList :values="c.Scope.RoutedPrefixes" /></dd>
                </template>
                <template v-if="c.Scope.AnycastPools?.length">
                  <dt>任播地址池</dt>
                  <dd><ValueList :values="c.Scope.AnycastPools" /></dd>
                </template>
                <template v-if="c.Scope.AnycastIPs?.length">
                  <dt>允许任播地址</dt>
                  <dd><ValueList :values="c.Scope.AnycastIPs" /></dd>
                </template>
              </template>
            </dl>
          </article>
        </template>
      </section>
    </div>
  </section>
</template>
