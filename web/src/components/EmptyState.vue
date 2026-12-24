<template>
  <div class="st" role="status">
    <el-icon :size="32" class="ic"><Box /></el-icon>
    <div class="t">{{ title || '暂无数据' }}</div>
    <div v-if="desc" class="d">{{ desc }}</div>
    <slot />
  </div>
</template>
<script setup lang="ts">
import { Box } from '@element-plus/icons-vue'
defineProps<{ title?: string; desc?: string }>()
</script>
<style scoped>
.st { display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 6px; padding: 32px 16px; text-align: center; color: var(--hg-text-secondary); }
.ic { color: #c0c8d4; }
.t { font-weight: 600; color: #475467; }
.d { font-size: 12px; }
</style>
