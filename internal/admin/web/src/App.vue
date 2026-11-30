<script setup lang="ts">
import { ref } from 'vue'
import UnlockIssuer from './components/UnlockIssuer.vue'
import { adminToken, unlockPrompt } from './api'
import { RouterView } from 'vue-router'
import { NAlert, NButton, NConfigProvider, NDialogProvider, NInput, zhCN, dateZhCN } from 'naive-ui'
import { act, busy, error, sync } from './workspace'
const ready = ref(false)
const input = ref('')
async function openWorkspace() {
  await act(async () => {
    ready.value = false
    adminToken.value = input.value.trim()
    input.value = ''
    await sync()
    ready.value = true
  })
}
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
      <main v-if="!ready || !adminToken" class="login-page">
        <form class="login-form form card" aria-labelledby="workspace-title" @submit.prevent="openWorkspace">
          <h1 id="workspace-title">Waysplice 签发工作台</h1>
          <div class="login-field">
            <label for="admin-token">管理员令牌</label>
            <NInput
              v-model:value="input"
              type="password"
              :input-props="{ id: 'admin-token', autocomplete: 'off' }"
              placeholder="签发工作目录中的 admin.token"
            />
          </div>
          <NAlert v-if="error" type="error">{{ error }}</NAlert>
          <NButton type="primary" attr-type="submit" :disabled="busy || !input.trim()" :loading="busy">
            打开工作台
          </NButton>
        </form>
      </main>
      <main v-else><RouterView /></main>
    </NDialogProvider>
  </n-config-provider>
</template>
<style scoped>
.login-page {
  overflow: auto;
}
.login-form {
  flex: none;
  width: min(100%, 26rem);
  margin: auto;
  padding: clamp(20px, 4vw, 32px);
  gap: 20px;
}
.login-field {
  display: grid;
  gap: 6px;
}
</style>
