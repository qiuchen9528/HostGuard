<template>
  <span class="sev" :style="{ color: info.color, borderColor: info.color + '55', background: info.color + '12' }">
    <span class="bar" :style="{ background: info.color }" aria-hidden="true" />{{ info.label }}<small v-if="showCode">{{ value }}</small>
  </span>
</template>
<script setup lang="ts">
import { computed } from 'vue'
import { SEVERITY } from '../utils/format'
const p = withDefaults(defineProps<{ value?: string | null; showCode?: boolean }>(), { showCode: false })
const info = computed(() => SEVERITY[p.value || ''] || { label: p.value || '无数据', color: '#667085' })
</script>
<style scoped>
.sev { display: inline-flex; align-items: center; gap: 6px; height: 24px; padding: 0 8px; border: 1px solid; border-radius: 6px; font-size: 12px; font-weight: 600; white-space: nowrap; }
.bar { width: 3px; height: 12px; border-radius: 2px; }
small { font-weight: 400; opacity: .75; }
</style>
