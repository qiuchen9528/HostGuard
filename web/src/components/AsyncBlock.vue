<template>
  <el-skeleton v-if="loading && !loaded" :rows="rows" animated />
  <ErrorState v-else-if="error" :message="error" @retry="$emit('retry')" />
  <EmptyState v-else-if="empty" :title="emptyTitle" :desc="emptyDesc"><slot name="empty" /></EmptyState>
  <div v-else v-loading="loading"><slot /></div>
</template>
<script setup lang="ts">
import EmptyState from './EmptyState.vue'
import ErrorState from './ErrorState.vue'
withDefaults(defineProps<{ loading: boolean; loaded?: boolean; error?: string; empty?: boolean; emptyTitle?: string; emptyDesc?: string; rows?: number }>(), { rows: 4 })
defineEmits<{ retry: [] }>()
</script>
