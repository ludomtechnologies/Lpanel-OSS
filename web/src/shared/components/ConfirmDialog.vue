<script setup lang="ts">
import AppDialog from './AppDialog.vue'
import Button from './AppButton.vue'

defineProps<{ title: string; message: string; action: string; danger?: boolean }>()
defineEmits<{ close: []; confirm: [] }>()
</script>

<template>
  <AppDialog :label="title" class="confirm-dialog" @close="$emit('close')">
    <h2>{{ title }}</h2>
    <p>{{ message }}</p>
    <div class="actions">
      <Button autofocus @click="$emit('close')">Cancel</Button>
      <Button :variant="danger ? 'danger' : 'primary'" @click="$emit('confirm')">{{ action }}</Button>
    </div>
  </AppDialog>
</template>
