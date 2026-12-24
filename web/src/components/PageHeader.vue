<template>
  <div class="ph">
    <div class="ph-text">
      <h1>{{ title }}</h1>
      <p v-if="subtitle">{{ subtitle }}</p>
    </div>
    <div class="ph-actions"><slot /></div>
  </div>
</template>
<script setup lang="ts">
defineProps<{ title: string; subtitle?: string }>()
</script>
<style scoped>
.ph { display: flex; align-items: flex-end; justify-content: space-between; gap: 16px; flex-wrap: wrap; margin-bottom: var(--hg-gap-section); }
h1 { margin: 0; font-size: 24px; font-weight: 700; letter-spacing: -.3px; }
p { margin: 6px 0 0; color: var(--hg-text-secondary); }
.ph-actions { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
</style>
