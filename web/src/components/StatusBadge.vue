<template>
  <span class="hg-badge" :class="'t-' + tone" :title="title"><i class="dot" aria-hidden="true" />{{ label }}</span>
</template>
<script setup lang="ts">
import type { Tone } from '../utils/format'
defineProps<{ label: string; tone: Tone; title?: string }>()
</script>
<style scoped>
.hg-badge { display: inline-flex; align-items: center; gap: 6px; height: 24px; padding: 0 10px; border-radius: 999px; font-size: 12px; font-weight: 500; white-space: nowrap; border: 1px solid transparent; }
.dot { width: 6px; height: 6px; border-radius: 50%; background: currentColor; }
.t-success { color: var(--hg-success); background: var(--hg-success-soft); border-color: #abefc6; }
.t-warning { color: #b54708; background: var(--hg-warning-soft); border-color: #fedf89; }
.t-danger { color: var(--hg-danger); background: var(--hg-danger-soft); border-color: #fecdca; }
.t-neutral { color: #475467; background: var(--hg-neutral-soft); border-color: #eaecf0; }
.t-primary { color: var(--hg-primary); background: var(--hg-primary-soft); border-color: #c7d7fe; }
</style>
