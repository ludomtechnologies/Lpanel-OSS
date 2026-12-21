import { t } from '../shared/i18n'

import type { ClientSchema } from './api'

export function registrarRecords(site: Pick<ClientSchema['SiteView'], 'domain' | 'aliases' | 'pointers'>, address: string | null) {
  if (!address) return []
  const type = address.includes(':') ? 'AAAA' : 'A'
  return [site.domain, ...new Set([...site.aliases, ...site.pointers].filter((name) => name !== site.domain))]
    .map((name) => ({ name, type, value: address }))
}

export function connectionStatus(status: ClientSchema['DomainConnection']['status'] | undefined) {
  if (status === 'connected') return t('connectedYourWebsiteAddressPointsHere')
  if (status === 'waiting') return t('stillWaitingCheckTheRecordsAtYour')
  return t('weCouldntVerifyTheConnectionCheckThe')
}
