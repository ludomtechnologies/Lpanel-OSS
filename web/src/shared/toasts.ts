import { defineStore } from 'pinia'
import { ref } from 'vue'

export const useToasts = defineStore('toasts', () => {
  const message = ref('')
  const tone = ref<'success' | 'error'>('success')

  function show(text: string, kind: typeof tone.value = 'success') {
    message.value = text
    tone.value = kind
  }

  function dismiss() {
    message.value = ''
  }

  return { message, tone, show, dismiss }
})
