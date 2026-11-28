<script setup lang="ts">
defineProps<{ values?: readonly string[] | null }>()
</script>
<template>
  <ul v-if="values?.length" class="value-list" role="list">
    <li v-for="value in values" :key="value">
      <code>{{ value }}</code>
    </li>
  </ul>
  <span v-else>—</span>
</template>
<style scoped>
.value-list {
  display: grid;
  gap: 4px;
  margin: 0;
  padding: 0;
  list-style: none;
  overflow-wrap: anywhere;
}
</style>
