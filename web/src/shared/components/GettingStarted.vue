<script setup lang="ts">
import { t } from '../i18n'
import { Circle, CircleCheck } from '@lucide/vue'
import { computed, ref } from 'vue'
import type { RouteLocationRaw } from 'vue-router'

const props = defineProps<{
  title: string
  storageKey: string
  items: { label: string; done?: boolean; unavailable?: string; to?: RouteLocationRaw }[]
}>()
const currentKey = ref('')
const dismissed = computed(() => {
  if (currentKey.value === props.storageKey) return true
  try { return globalThis.localStorage?.getItem(props.storageKey) === '1' } catch { return false }
})
const done = computed(() => props.items.filter((item) => item.done).length)
function dismiss() {
  currentKey.value = props.storageKey
  try { globalThis.localStorage?.setItem(props.storageKey, '1') } catch { /* Session-only dismissal. */ }
}
</script>

<template>
  <section v-if="items.length && !dismissed" class="card easy-checklist">
    <div class="section-heading">
      <div><h2>{{ title }}</h2><p>{{ t('doneOfLengthComplete', { done, length: items.length }) }}</p></div>
      <button class="ghost" type="button" @click="dismiss">{{ t('dismissChecklist') }}</button>
    </div>
    <progress :value="done" :max="items.length" :aria-label="title" />
    <ul>
      <li v-for="item in items" :key="item.label">
        <CircleCheck v-if="item.done" class="done" :size="19" aria-hidden="true" />
        <Circle v-else :size="19" aria-hidden="true" />
        <RouterLink v-if="item.to && !item.done" :to="item.to">{{ item.label }}</RouterLink>
        <span v-else>{{ item.label }}</span>
        <small>{{ item.done ? t('complete') : item.done === false ? t('toDo') : item.unavailable ?? t('statusUnavailable') }}</small>
      </li>
    </ul>
  </section>
</template>
