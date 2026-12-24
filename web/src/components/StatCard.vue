<template>
  <component :is="clickable ? 'button' : 'div'" class="hg-card stat" :class="{ clickable }" :aria-label="`${label}：${display}`" @click="clickable && $emit('click')">
    <div class="top">
      <span class="label">{{ label }}</span>
      <span class="icon" :class="'t-' + tone" aria-hidden="true"><el-icon :size="18"><component :is="icon" /></el-icon></span>
    </div>
    <div class="value" :class="'v-' + tone">{{ display }}</div>
    <div v-if="hint" class="hint">{{ hint }}</div>
  </component>
</template>
<script setup lang="ts">
import { computed, type Component } from 'vue'
import { fmtNum, type Tone } from '../utils/format'
const p = defineProps<{ label: string; value?: number | null; icon: Component; tone?: Tone; hint?: string; clickable?: boolean }>()
defineEmits<{ click: [] }>()
const tone = computed(() => p.tone || 'primary')
const display = computed(() => fmtNum(p.value))
</script>
<style scoped>
.stat { text-align: left; font: inherit; color: inherit; width: 100%; display: flex; flex-direction: column; gap: 8px; }
.clickable { cursor: pointer; transition: border-color .15s, box-shadow .15s; }
.clickable:hover { box-shadow: var(--hg-shadow-hover); transform: translateY(-2px); }
.top { display: flex; justify-content: space-between; align-items: center; }
.label { color: var(--hg-text-secondary); font-size: 13px; }
.icon { width: 40px; height: 40px; border-radius: 12px; display: grid; place-items: center; }
.value { font-size: 30px; font-weight: 700; line-height: 1.1; letter-spacing: -.5px; font-variant-numeric: tabular-nums; }
.hint { font-size: 12px; color: var(--hg-text-tertiary); }
.t-success { color: var(--hg-success); background: var(--hg-success-soft); }
.t-warning { color: var(--hg-warning); background: var(--hg-warning-soft); }
.t-danger { color: var(--hg-danger); background: var(--hg-danger-soft); }
.t-neutral { color: var(--hg-neutral); background: var(--hg-neutral-soft); }
.t-primary { color: var(--hg-primary); background: var(--hg-primary-soft); }
.v-danger { color: var(--hg-danger); }
.v-success { color: var(--hg-success); }
.v-warning { color: var(--hg-warning); }
.v-neutral { color: #475467; }
</style>
