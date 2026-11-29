<script setup lang="ts">
import { NAlert, NButton, NDescriptions, NDescriptionsItem, NSelect, NSpin, NTree, type TreeOption } from 'naive-ui'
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
            <NDescriptions :column="1" size="small" bordered label-placement="left">
              <NDescriptionsItem label="签发者">{{ c.Issuer }}</NDescriptionsItem>
              <NDescriptionsItem label="证书指纹（SHA-256）">
                <code>{{ c.Fingerprint }}</code>
              </NDescriptionsItem>
              <NDescriptionsItem label="序列号">{{ c.Serial }}</NDescriptionsItem>
              <NDescriptionsItem label="有效期">{{ date(c.From) }} — {{ date(c.Until) }}</NDescriptionsItem>
              <NDescriptionsItem v-if="c.Addresses?.length" label="主地址">
                <ValueList :values="c.Addresses" />
              </NDescriptionsItem>
              <NDescriptionsItem v-if="c.Prefixes?.length" label="签发网段">
                <ValueList :values="c.Prefixes" />
              </NDescriptionsItem>
              <template v-if="c.Scope">
                <NDescriptionsItem label="网络">{{ c.Scope.Network }}</NDescriptionsItem>
                <template v-if="c.Scope.RoutedPrefixes?.length">
                  <NDescriptionsItem :label="c.Prefixes?.length ? '可授权的下游网段' : '允许节点发布的网段'">
                    <ValueList :values="c.Scope.RoutedPrefixes" />
                  </NDescriptionsItem>
                </template>
                <template v-if="c.Scope.AnycastPools?.length">
                  <NDescriptionsItem label="任播地址池"><ValueList :values="c.Scope.AnycastPools" /></NDescriptionsItem>
                </template>
                <template v-if="c.Scope.AnycastIPs?.length">
                  <NDescriptionsItem label="允许节点使用的任播地址">
                    <ValueList :values="c.Scope.AnycastIPs" />
                  </NDescriptionsItem>
                </template>
              </template>
            </NDescriptions>
          </article>
        </template>
      </section>
    </div>
  </section>
</template>
