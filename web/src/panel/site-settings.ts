import { t } from '../shared/i18n'

import { Globe, Wrench } from '@lucide/vue'
import { computed, ref, watch } from 'vue'

import { settingCommands, type CommandSources, type SearchSetting } from '../shared/command-search'
import type { Command } from '../shared/navigation'
import { useResource } from '../shared/resource'
import type { ClientSchema, useClientApi } from './api'
import { siteRoute, siteTabs } from './site-tabs'

export const siteToolsSettings = (): readonly SearchSetting[] => [
  [t('redirects'), 'site-redirects', '301 302 rewrite'], [t('customErrorPages'), 'site-error-pages', '404 500'],
  [t('directoryProtection'), 'site-directory-protection', 'password basic auth'],
]

export const wafSettings = (): readonly SearchSetting[] => [
  [t('firewallMode'), 'waf-mode', 'waf blocking detection'], [t('paranoiaLevel'), 'waf-paranoia', 'waf crs'],
  [t('excludedRuleIds'), 'waf-exclusions', 'waf exceptions'],
]

export function siteCommands(site: Pick<ClientSchema['SiteView'], 'id' | 'domain' | 'pending_action'>, current = false): Command[] {
  if (!Number.isSafeInteger(site.id) || site.id <= 0 || site.pending_action === 'create' || site.pending_action === 'delete') return []
  const context = site.domain
  const ready = site.pending_action === null
  const runtime = siteRoute(site.id, 'runtime')
  const tools = { name: 'site-tools', query: { site: site.id } }
  const tabs: Command[] = siteTabs.filter(({ id }) => id !== 'security' || ready).map((tab) => ({
    label: tab.id === 'overview' ? t('siteOverview') : tab.label,
    to: siteRoute(site.id, tab.id), icon: tab.icon, context,
    keywords: 'keywords' in tab ? tab.keywords : undefined,
    requires: tab.id === 'security' ? 'waf' : undefined,
  }))
  if (ready) tabs.push({ label: t('siteTools'), to: tools, icon: Wrench, context })
  const settings = [
    ...settingCommands([[t('phpVersion'), 'site-php-version', 'php-fpm change']], context, runtime),
    ...settingCommands([[t('domainNames'), 'site-domain-names', 'dns aliases parked domains']], context, siteRoute(site.id, 'domains')),
    ...settingCommands([[t('dnsRecords'), 'dns-title', 'zone nameservers a aaaa cname mx txt ttl']], context, siteRoute(site.id, 'domains')),
    ...settingCommands([[t('securityCertificateHttps'), 'ssl-title', 'ssl tls acme']], context, siteRoute(site.id, 'ssl')),
    ...settingCommands([[t('hostedApps'), 'runtime-title', 'nodejs python redis']], context, siteRoute(site.id, 'apps')),
    ...settingCommands(ready ? [[t('imageOptimization'), 'site-image-optimization', 'webp compress']] : [], context, runtime),
    ...settingCommands(ready || site.pending_action === 'configure_page_cache'
      ? [[t('pageCache'), 'site-page-cache', 'nginx fastcgi wordpress']] : [], context, runtime),
    ...settingCommands(ready ? [[t('stagingAndCloning'), 'site-copy', 'clone copy push live']] : [], context, siteRoute(site.id)),
    ...settingCommands(ready ? siteToolsSettings() : [], context, tools),
    ...settingCommands(ready ? wafSettings() : [], context, { name: 'waf', query: { site: site.id } }),
  ]
  const connectDomain: Command = {
    label: t('connectMyDomain'), to: { name: 'connect-domain', query: { site: site.id } }, icon: Globe, context,
  }
  return [...tabs, ...settings, connectDomain].map((command) => ({
    ...command, site: true,
    keywords: current ? t('valueCurrentSite', { value: command.keywords ?? '' }) : command.keywords,
  }))
}

export function useSiteCommandSources(api: ReturnType<typeof useClientApi>): CommandSources {
  const { data, pending, error } = useResource(async (signal) => {
    const [sites, accounts] = await Promise.all([api.sites(signal), api.accounts(signal)])
    const active = new Set(accounts.filter(({ status }) => status === 'active').map(({ id }) => id))
    return sites.filter(({ id, account_id }) => active.has(account_id) && Number.isSafeInteger(id) && id > 0)
  }, t('couldNotLoadSiteSettings'), { timeoutMs: 5000 })
  const readySite = computed(() => data.value?.find(({ pending_action }) => pending_action === null)?.id)
  // The server-wide ModSecurity flag is exposed to clients through the site firewall view.
  const waf = useResource(async (signal) => {
    return readySite.value === undefined ? null : await api.waf(readySite.value, signal)
  }, t('couldNotLoadFirewallAvailability'), { timeoutMs: 5000 })
  watch(readySite, waf.refresh)
  return {
    commands: computed(() => data.value?.flatMap((site) => siteCommands(site)) ?? []),
    features: computed(() => waf.data.value?.enabled === true ? ['waf'] : []),
    pending: computed(() => pending.value || waf.pending.value),
    error,
  }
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
  }, t('couldNotLoadYourSites'))
  const chosenId = ref<number>()
  const site = computed(() => {
    const id = scope.siteId === undefined ? chosenId.value : scope.siteId
    if (id !== undefined) return sites.data.value?.find((site) => site.id === id)
    return scope.chooseSite ? undefined : sites.data.value?.[0]
  })
  return { sites, site, chosenId }
}
