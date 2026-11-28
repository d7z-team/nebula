<script setup lang="ts">
import { NTable } from 'naive-ui'
defineProps<{ label: string; columns: string[] }>()
</script>
<template>
  <div class="table-viewport" role="region" :aria-label="label" tabindex="0">
    <NTable size="small" :aria-label="label" :class="{ wide: columns.length > 3 }">
      <thead>
        <tr>
          <th v-for="column in columns" :key="column" scope="col">{{ column }}</th>
        </tr>
      </thead>
      <tbody><slot /></tbody>
    </NTable>
  </div>
</template>
<style scoped>
.table-viewport {
  min-width: 0;
  max-width: 100%;
  overflow-x: auto;
}
.wide {
  min-width: 36rem;
}
.table-viewport :deep(td) {
  vertical-align: middle;
  overflow-wrap: anywhere;
}
</style>
