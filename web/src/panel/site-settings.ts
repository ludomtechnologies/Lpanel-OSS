import { computed, ref } from 'vue'

import { settingCommands } from '../shared/command-search'
import { useResource } from '../shared/resource'
import type { ClientSchema, useClientApi } from './api'
import { siteRoute } from './site-tabs'

export function siteSettingCommands(site: ClientSchema['SiteView'], context: string) {
  const runtime = siteRoute(site.id, 'runtime')
  return [
    ...settingCommands([['PHP version', 'site-php-version', 'php-fpm change']], context, runtime),
    ...settingCommands([['Domain names', 'site-domain-names', 'dns aliases parked domains']], context, siteRoute(site.id, 'domains')),
    ...settingCommands([['Security certificate (HTTPS)', 'ssl-title', 'ssl tls acme']], context, siteRoute(site.id, 'ssl')),
    ...settingCommands([['Hosted apps', 'runtime-title', 'nodejs python redis']], context, siteRoute(site.id, 'apps')),
    ...settingCommands(site.pending_action === null ? [['Image optimization', 'site-image-optimization', 'webp compress']] : [], context, runtime),
    ...settingCommands(site.pending_action === null || site.pending_action === 'configure_page_cache'
      ? [['Page cache', 'site-page-cache', 'nginx fastcgi wordpress']] : [], context, runtime),
  ]
}

export async function loadSiteSettingCommands(api: ReturnType<typeof useClientApi>, signal: AbortSignal) {
  const [sites, accounts] = await Promise.all([api.sites(signal), api.accounts(signal)])
  const active = new Set(accounts.filter(({ status }) => status === 'active').map(({ id }) => id))
  return sites.filter(({ id, account_id, pending_action }) => Number.isSafeInteger(id) && id > 0
    && active.has(account_id) && (pending_action === null || pending_action === 'configure_page_cache'))
    .flatMap((site) => siteSettingCommands(site, site.domain))
}

export interface SiteSettingsScope {
  siteId?: number | null
  chooseSite?: boolean
}

export function useSiteSettings(api: ReturnType<typeof useClientApi>, scope: SiteSettingsScope) {
  const sites = useResource(async (signal) => {
    const [sites, accounts] = await Promise.all([api.sites(signal), api.accounts(signal)])
    const active = new Set(accounts.filter(({ status }) => status === 'active').map(({ id }) => id))
    return sites.filter(({ pending_action }) => pending_action === null)
      .map((site) => ({ ...site, editable: active.has(site.account_id) }))
  }, 'Could not load your sites.')
  const chosenId = ref<number>()
  const site = computed(() => {
    const id = scope.siteId === undefined ? chosenId.value : scope.siteId
    if (id !== undefined) return sites.data.value?.find((site) => site.id === id)
    return scope.chooseSite ? undefined : sites.data.value?.[0]
  })
  return { sites, site, chosenId }
}
