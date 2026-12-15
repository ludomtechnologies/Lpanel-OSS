import type { ClientSchema } from './api'

export function registrarRecords(site: Pick<ClientSchema['SiteView'], 'domain' | 'aliases' | 'pointers'>, address: string | null) {
  if (!address) return []
  const type = address.includes(':') ? 'AAAA' : 'A'
  return [site.domain, ...new Set([...site.aliases, ...site.pointers].filter((name) => name !== site.domain))]
    .map((name) => ({ name, type, value: address }))
}

export function connectionStatus(status: ClientSchema['DomainConnection']['status'] | undefined) {
  if (status === 'connected') return 'Connected. Your website address points here.'
  if (status === 'waiting') return 'Still waiting. Check the records at your registrar and give your changes time to take effect.'
  return 'We couldn’t verify the connection. Check the records and try again.'
}
