<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { RouterView } from 'vue-router'
import { NAlert, NButton, NConfigProvider, NDialogProvider, zhCN, dateZhCN } from 'naive-ui'
import { act, busy, error, notice, sync } from './workspace'
const ready = ref(false)
async function openWorkspace() {
  const ok = await act(async () => {
    await sync()
    return true
  })
  if (ok) ready.value = true
}
onMounted(openWorkspace)
</script>
<template>
  <n-config-provider
    :locale="zhCN"
    :date-locale="dateZhCN"
    :theme-overrides="{
      common: {
        primaryColor: '#205b47',
        primaryColorHover: '#34765c',
        primaryColorPressed: '#194535',
        borderRadius: '6px'
      }
    }"
  >
    <NDialogProvider>
      <main>
        <template v-if="!ready">
          <NAlert v-if="error" title="无法打开签发工作目录" type="error">
            {{ error }}
            <NButton secondary :loading="busy" @click="openWorkspace">重试</NButton>
          </NAlert>
          <p v-else role="status">正在读取工作目录…</p>
        </template>
        <template v-else>
          <div v-if="error || notice" class="workspace-status">
            <NAlert v-if="error" type="error" role="alert">{{ error }}</NAlert>
            <p v-if="notice" class="notice" role="status">{{ notice }}</p>
          </div>
          <RouterView />
        </template>
      </main>
    </NDialogProvider>
  </n-config-provider>
</template>
