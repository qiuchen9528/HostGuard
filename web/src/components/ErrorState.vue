<template>
  <div class="st" role="alert">
    <el-icon :size="30" class="ic"><WarningFilled /></el-icon>
    <div class="t">{{ title || '加载失败' }}</div>
    <div class="d">{{ message }}</div>
    <el-button size="small" :icon="Refresh" @click="$emit('retry')">重试</el-button>
  </div>
</template>
<script setup lang="ts">
import { WarningFilled, Refresh } from '@element-plus/icons-vue'
defineProps<{ title?: string; message?: string }>()
defineEmits<{ retry: [] }>()
</script>
<style scoped>
.st { display: flex; flex-direction: column; align-items: center; gap: 8px; padding: 28px 16px; text-align: center; }
.ic { color: var(--hg-danger); }
.t { font-weight: 600; }
.d { font-size: 12px; color: var(--hg-text-secondary); max-width: 480px; word-break: break-all; }
</style>
