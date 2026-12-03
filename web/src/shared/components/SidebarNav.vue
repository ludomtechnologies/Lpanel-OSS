<script setup lang="ts">
import { RouterLink } from 'vue-router'

import type { NavigationGroup } from '../navigation'

defineProps<{ groups: NavigationGroup[]; collapsed?: boolean }>()
defineEmits<{ navigate: [] }>()
</script>

<template>
  <nav class="sidebar-nav" aria-label="Panel">
    <div v-for="group in groups" :key="group.label" class="nav-group" :aria-label="group.label" role="group">
      <p class="nav-group-label" aria-hidden="true">{{ group.label }}</p>
      <RouterLink
        v-for="item in group.items"
        :key="item.label"
        :to="item.to"
        class="nav-link"
        :title="collapsed ? item.label : undefined"
        :aria-label="item.label"
        @click="$emit('navigate')"
      >
        <component :is="item.icon" :size="18" aria-hidden="true" />
        <span class="nav-link-label">{{ item.label }}</span>
      </RouterLink>
    </div>
  </nav>
</template>
