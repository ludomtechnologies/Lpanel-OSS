import { t } from '../shared/i18n'

import { computed, inject, ref, type InjectionKey } from 'vue'

import { useAdminApi } from './api'
import { useResource } from './resource'

export function useAttentionResources(authenticated: () => boolean = () => true) {
  const api = useAdminApi()
  const counts = useResource(
    (signal) => authenticated() ? api.dashboardCounts(signal) : Promise.resolve(null),
    () => t('couldNotLoadOrderAndJobTotals'),
  )
  const updates = useResource(
    (signal) => authenticated() ? api.updates(signal) : Promise.resolve(null),
    () => t('couldNotLoadUpdateStatus'),
  )
  const pending = computed(() => counts.data.value?.pending_orders)
  const failed = computed(() => counts.data.value?.failed_jobs)
  const updateAvailable = computed(() => updates.data.value?.status?.state === 'available')
  const guardFindings = ref(false)

  function refresh() {
    void counts.refresh()
    void updates.refresh()
  }

  return { counts, updates, pending, failed, updateAvailable, guardFindings, refresh }
}

export const attentionKey: InjectionKey<ReturnType<typeof useAttentionResources>> = Symbol('admin attention')

export function useAttention() {
  return inject(attentionKey, useAttentionResources, true)
}
