<script setup lang="ts">
import { UserRound } from '@lucide/vue'

defineProps<{ name: string; role: string }>()
</script>

<template>
  <div class="sidebar-workspace" :title="name ? `${name} · ${role}` : role">
    <span class="avatar" aria-hidden="true">
      <UserRound v-if="!name" :size="16" />
      <template v-else>{{ name.slice(0, 1).toUpperCase() }}</template>
    </span>
    <div class="workspace-copy">
      <strong>{{ name || role }}</strong>
      <small v-if="name">{{ role }}</small>
    </div>
  </div>
</template>
