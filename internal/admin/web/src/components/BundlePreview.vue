<script setup lang="ts">
import { NAlert, NButton, NSelect, NSpin, NTree, type TreeOption } from 'naive-ui'
import { ArrowLeft, Download, Eye, EyeOff, FileCode, Folder } from '@lucide/vue'
import { computed, h, defineAsyncComponent, ref, watch } from 'vue'
import ValueList from './ValueList.vue'
import { date, saveFile } from '../forms'
import type { Bundle } from '../workspace'
import { operationError, json, type Certificate } from '../api'
const CodeViewer = defineAsyncComponent(() => import('./CodeViewer.vue'))
const props = defineProps<{ bundle: Bundle }>()
defineEmits<{ close: [] }>()
const path = ref('node.yml'),
  raw = ref(false),
  certs = ref<Certificate[]>([]),
  error = ref(''),
  loading = ref(false)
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
const fileOptions = computed(() =>
  Object.keys(files.value)
    .sort()
    .map((value) => ({ label: value, value }))
)
const decoder = new TextDecoder()
const certificate = computed(() => path.value.endsWith('.pem'))
watch(
  path,
  async (p, _, onCleanup) => {
    raw.value = false
    certs.value = []
    error.value = ''
    loading.value = certificate.value
    let current = true
    onCleanup(() => {
      current = false
    })
    if (!certificate.value) return
    try {
      const chain = await json<Certificate[]>('inspect/cert', files.value[p])
      if (current) certs.value = chain
    } catch (e) {
      if (current) error.value = operationError(e)
    } finally {
      if (current) loading.value = false
    }
  },
  { immediate: true }
)
</script>
<template>
  <section class="card preview">
    <div class="preview-heading">
      <NButton quaternary aria-label="关闭预览" title="返回证书" @click="$emit('close')">
        <template #icon><ArrowLeft /></template>
      </NButton>
      <div class="preview-name">
        <h2>部署包预览</h2>
        <code>{{ bundle.name }}.zip</code>
      </div>
      <NButton type="primary" @click="saveFile(bundle.blob, bundle.name + '.zip')">
        <template #icon><Download /></template>
        导出 ZIP
      </NButton>
    </div>
    <NAlert v-if="files['pki/node.key']" type="warning">私钥仅在首次部署包中提供。</NAlert>
    <NSelect class="file-select" aria-label="部署文件" :options="fileOptions" v-model:value="path" />
    <div class="explorer">
      <div class="file-tree">
        <NTree
          role="tree"
          aria-label="部署文件"
          :node-props="({ option }) => ({ role: 'treeitem', 'aria-selected': option.key === path })"
          :data="tree"
          :render-prefix="({ option }) => h(option.children ? Folder : FileCode, { size: 16, 'aria-hidden': true })"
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
            <template #icon><component :is="raw ? EyeOff : Eye" /></template>
            {{ raw ? '隐藏私钥' : '显示私钥' }}
          </NButton>
          <NButton text type="primary" v-if="certificate" @click="raw = !raw">
            {{ raw ? '证书详情' : '查看 PEM' }}
          </NButton>
        </div>
        <NAlert v-if="error" role="alert" type="error">{{ error }}</NAlert>
        <NSpin v-else-if="loading" class="selection-state" />
        <NAlert v-else-if="path.endsWith('.key') && !raw" type="info">私钥已隐藏</NAlert>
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
              <dt>证书指纹（SHA-256）</dt>
              <dd>
                <code>{{ c.Fingerprint }}</code>
              </dd>
              <dt>序列号</dt>
              <dd>{{ c.Serial }}</dd>
              <dt>有效期</dt>
              <dd>{{ date(c.From) }} — {{ date(c.Until) }}</dd>
              <template v-if="c.MaxPathLen !== undefined">
                <dt>扩展密钥用途</dt>
                <dd>
                  <ValueList v-if="c.ExtendedKeyUsage?.length" :values="c.ExtendedKeyUsage" />
                  <span v-else>未限制</span>
                </dd>
                <dt>可再委派的 CA 层数</dt>
                <dd>{{ c.MaxPathLen < 0 ? '不限' : c.MaxPathLen }}</dd>
              </template>
              <template v-if="c.Addresses?.length">
                <dt>主地址</dt>
                <dd><ValueList :values="c.Addresses" /></dd>
              </template>
              <template v-if="c.Prefixes?.length">
                <dt>签发网段</dt>
                <dd><ValueList :values="c.Prefixes" /></dd>
              </template>
              <template v-if="c.Scope">
                <dt>网络</dt>
                <dd>{{ c.Scope.Network }}</dd>
                <template v-if="c.Scope.RoutedPrefixes?.length">
                  <dt>{{ c.Prefixes?.length ? '可授权的下游网段' : '允许节点发布的网段' }}</dt>
                  <dd><ValueList :values="c.Scope.RoutedPrefixes" /></dd>
                </template>
                <template v-if="c.Scope.AnycastPools?.length">
                  <dt>任播地址池</dt>
                  <dd><ValueList :values="c.Scope.AnycastPools" /></dd>
                </template>
                <template v-if="c.Scope.AnycastIPs?.length">
                  <dt>允许节点使用的任播地址</dt>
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
