<script setup lang="ts">
import { t } from '../i18n'
import { computed, ref } from 'vue'

import AppDialog from './AppDialog.vue'
import Button from './AppButton.vue'

const props = defineProps<{ title: string; message: string; details?: string[]; action: string; danger?: boolean; verification?: string }>()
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
    <ul v-if="details?.length">
      <li v-for="(detail, index) in details" :key="index">{{ detail }}</li>
    </ul>
    <slot />
    <form @submit.prevent="submit">
      <label v-if="verification" class="field">
        <i18n-t keypath="typeToConfirm" tag="span" scope="global">
          <template #verification><strong>{{ verification }}</strong></template>
        </i18n-t>
        <input v-model="typed" autocomplete="off" autocapitalize="off" spellcheck="false" required>
      </label>
      <div class="actions">
        <Button autofocus @click="$emit('close')">{{ t('cancel') }}</Button>
        <Button :variant="danger ? 'danger' : 'primary'" :disabled="!ready" @click="submit">{{ action }}</Button>
      </div>
    </form>
  </AppDialog>
</template>
