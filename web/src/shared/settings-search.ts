import { t } from './i18n'

import type { SearchSetting } from './command-search'

export const twoFactorKeywords = '2fa 2-factor mfa totp authentication security'
export const twoFactorSettings = (): readonly SearchSetting[] => [
  [t('authenticatorApp'), 'authenticator-title', '2fa mfa totp recovery codes'],
]

export const notificationKeywords = 'alerts email telegram webhook'
export const notificationSettings = (): readonly SearchSetting[] => [
  [t('emailNotifications'), 'notification-email', 'alerts'],
  [t('telegramChatId'), 'notification-telegram-chat', 'alerts'],
  [t('telegramBotToken'), 'notification-telegram-token', 'alerts credentials'],
  [t('webhookUrl'), 'notification-webhook-url', 'integration endpoint alerts'],
  [t('webhookSigningSecret'), 'notification-webhook-secret', 'integration alerts'],
  [t('notificationEvents'), 'notification-events', 'alerts preferences'],
  [t('deliveryLog'), 'notification-log', 'alerts history retries'],
]

export const dnsKeywords = 'dns zone records nameserver a aaaa cname mx txt ttl'
