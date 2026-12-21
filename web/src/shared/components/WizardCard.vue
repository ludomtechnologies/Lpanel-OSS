<script setup lang="ts">
import { t } from '../i18n'
import { nextTick, onMounted, ref, watch } from 'vue'

const props = defineProps<{ steps: readonly string[]; step: number; error?: string; focusOnOpen?: boolean }>()
const heading = ref<globalThis.HTMLElement>()
onMounted(() => { if (props.focusOnOpen) heading.value?.focus?.() })
watch(() => props.step, async () => {
  await nextTick()
  heading.value?.focus?.()
})
</script>

<template>
  <section class="card guided-card">
    <ol class="guided-steps" :aria-label="t('steps')">
      <li v-for="(label, index) in steps" :key="label" :aria-current="step === index ? 'step' : undefined"
        :class="{ completed: step > index }">
        <span aria-hidden="true">{{ step > index ? '✓' : index + 1 }}</span>{{ label }}
      </li>
    </ol>
    <h2 ref="heading" tabindex="-1">{{ steps[step] }}</h2>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <slot />
  </section>
</template>
