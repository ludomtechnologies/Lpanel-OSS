import type { SearchSetting } from './command-search'

export const twoFactorKeywords = '2fa 2-factor mfa totp authentication security'
export const twoFactorSettings = [
  ['Authenticator app', 'authenticator-title', '2fa mfa totp recovery codes'],
] as const satisfies readonly SearchSetting[]

export const notificationKeywords = 'alerts email telegram webhook'
export const notificationSettings = [
  ['Email notifications', 'notification-email', 'alerts'],
  ['Telegram chat ID', 'notification-telegram-chat', 'alerts'],
  ['Telegram bot token', 'notification-telegram-token', 'alerts credentials'],
  ['Webhook URL', 'notification-webhook-url', 'integration endpoint alerts'],
  ['Webhook signing secret', 'notification-webhook-secret', 'integration alerts'],
  ['Notification events', 'notification-events', 'alerts preferences'],
  ['Delivery log', 'notification-log', 'alerts history retries'],
] as const satisfies readonly SearchSetting[]

export const dnsKeywords = 'dns zone records nameserver a aaaa cname mx txt ttl'
