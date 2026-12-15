<script setup lang="ts">
import { computed, ref } from 'vue'

import AppDialog from './AppDialog.vue'
import Button from './AppButton.vue'

const props = defineProps<{ title: string; message: string; action: string; danger?: boolean; verification?: string }>()
const emit = defineEmits<{ close: []; confirm: [] }>()
const typed = ref('')
const confirmed = ref(false)
const ready = computed(() => !confirmed.value && (!props.verification || typed.value === props.verification))

function submit() {
  if (!ready.value) return
  confirmed.value = true
  emit('confirm')
}
</script>

<template>
  <AppDialog :label="title" class="confirm-dialog" @close="$emit('close')">
    <h2>{{ title }}</h2>
    <p>{{ message }}</p>
    <form @submit.prevent="submit">
      <label v-if="verification" class="field">
        <span>Type <strong>{{ verification }}</strong> to confirm</span>
        <input v-model="typed" autocomplete="off" autocapitalize="off" spellcheck="false" required>
      </label>
      <div class="actions">
        <Button autofocus @click="$emit('close')">Cancel</Button>
        <Button :variant="danger ? 'danger' : 'primary'" :disabled="!ready" @click="submit">{{ action }}</Button>
      </div>
    </form>
  </AppDialog>
</template>
