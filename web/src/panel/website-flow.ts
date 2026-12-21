import { t } from '../shared/i18n'

import type { ClientSchema } from './api'

type App = ClientSchema['AppInstallRequest']['app']

export function websiteDefaults(accounts: ClientSchema['ClientAccountView'][], domain = '') {
  const account = accounts.find(({ status, site_count, plan }) => status === 'active' && site_count < plan.max_sites)
  return { accountId: account?.id, domain, secure: true, adminUser: 'admin' }
}

export function appRequest(app: App, version: string, adminUser: string, email: string): ClientSchema['AppInstallRequest'] {
  return {
    app, version, path: '/',
    ...(app === 'laravel' ? {} : { admin_user: adminUser, admin_email: email }),
  }
}

export function websiteSummary(address: string, content: string, secure: boolean, php?: string) {
  return [
    { label: t('websiteAddress'), value: address },
    { label: t('startWith'), value: content },
    { label: t('secureBrowsingHttps'), value: secure ? t('requestAFreeCertificate') : t('setUpLater') },
    { label: 'PHP', value: php || t('hostingAccountDefault') },
  ]
}
