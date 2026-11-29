<script setup lang="ts">
import { onMounted, ref } from 'vue'
import UnlockIssuer from './components/UnlockIssuer.vue'
import { unlockPrompt } from './api'
import { RouterView } from 'vue-router'
import { NAlert, NButton, NConfigProvider, NDialogProvider, NSpin, zhCN, dateZhCN } from 'naive-ui'
import { act, busy, error, sync } from './workspace'
const ready = ref(false)
async function openWorkspace() {
  if (await act(sync)) ready.value = true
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
      <UnlockIssuer v-if="unlockPrompt" :key="unlockPrompt.issuer" :prompt="unlockPrompt" />
      <main>
        <template v-if="!ready">
          <NAlert v-if="error" title="无法打开签发工作目录" type="error">
            {{ error }}
            <NButton secondary :loading="busy" @click="openWorkspace">重试</NButton>
          </NAlert>
          <NSpin v-else class="selection-state" role="status" aria-label="正在读取工作目录" />
        </template>
        <RouterView v-else />
      </main>
    </NDialogProvider>
  </n-config-provider>
</template>
