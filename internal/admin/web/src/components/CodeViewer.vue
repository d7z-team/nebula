<script setup lang="ts">
import { onMounted, onBeforeUnmount, ref, watch } from 'vue'
import * as monaco from 'monaco-editor/editor.js'
import 'monaco-editor/features/find/register.js'
import 'monaco-editor/features/codicon/register.js'
import 'monaco-editor/languages/definitions/yaml/register.js'
import EditorWorker from 'monaco-editor/editor/editor.worker.js?worker'
Object.assign(self, { MonacoEnvironment: { getWorker: () => new EditorWorker() } })
const props = defineProps<{ text: string; language: string }>()
const element = ref<HTMLDivElement>()
let editor: monaco.editor.IStandaloneCodeEditor | undefined
let model: monaco.editor.ITextModel | undefined
onMounted(() => {
  if (!element.value) return
  model = monaco.editor.createModel(props.text || '', props.language || 'plaintext')
  editor = monaco.editor.create(element.value, {
    model,
    readOnly: true,
    domReadOnly: true,
    automaticLayout: true,
    minimap: { enabled: false },
    fontSize: 13,
    lineNumbersMinChars: 3,
    scrollBeyondLastLine: false,
    wordWrap: 'on',
    ariaLabel: '部署文件内容'
  })
})
watch(
  () => [props.text, props.language],
  () => {
    if (model) {
      model.setValue(props.text || '')
      monaco.editor.setModelLanguage(model, props.language || 'plaintext')
    }
  }
)
onBeforeUnmount(() => {
  editor?.dispose()
  model?.dispose()
})
</script>
<template><div class="code-view" ref="element"></div></template>
