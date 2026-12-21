import { t } from '../shared/i18n'

import type { ClientSchema } from './api'

export const mailboxStorage = 100

export function mailboxName(value: string) {
  const local = value.trim().toLowerCase()
  return /^[a-z0-9_][a-z0-9_.-]{0,63}$/.test(local) ? local : ''
}

export function mailboxPasswordValid(password: string) {
  return password.length >= 12 && new TextEncoder().encode(password).length <= 128 && !/[\p{Cc}\p{Cs}]/u.test(password)
}

export function passwordStrength(password: string) {
  if (!mailboxPasswordValid(password)) return { label: t('tooShortOrInvalid'), value: 0 }
  const variety = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^\p{L}\p{N}]/u].filter((pattern) => pattern.test(password)).length
  if (password.length >= 18 && variety >= 3) return { label: t('strong'), value: 3 }
  if (password.length >= 15 && variety >= 2) return { label: t('fair'), value: 2 }
  return { label: t('weak'), value: 1 }
}

export function mailboxChange(domain: ClientSchema['MailView'], local: string, password: string): ClientSchema['MailEdit'] {
  return {
    revision: domain.revision, catch_all: domain.catch_all, forwarders: domain.forwarders, lists: domain.lists,
    mailboxes: [...domain.mailboxes, { local, password, quota_mb: mailboxStorage, vacation: null }],
  }
}

export function smtpSettings(host: string, submission: ClientSchema['ClientMailOverview']['submission']) {
  if (!submission) return []
  return [
    { label: t('outgoingMailSmtp'), value: `${host}, port ${submission.starttls_port}, STARTTLS` },
    { label: t('outgoingMailSmtpOverTls'), value: `${host}, port ${submission.implicit_tls_port}, SSL/TLS` },
  ]
}

export function mailAppSettings(address: string, mail: ClientSchema['ClientMailOverview']) {
  const { host, submission } = mail
  return [
    { label: t('username'), value: address },
    { label: t('incomingMailImap'), value: `${host}, port 993, SSL/TLS` },
    { label: t('incomingMailPop3'), value: `${host}, port 995, SSL/TLS` },
    ...smtpSettings(host, submission),
  ]
}
