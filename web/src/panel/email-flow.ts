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
  if (!mailboxPasswordValid(password)) return { label: 'Too short or invalid', value: 0 }
  const variety = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^\p{L}\p{N}]/u].filter((pattern) => pattern.test(password)).length
  if (password.length >= 18 && variety >= 3) return { label: 'Strong', value: 3 }
  if (password.length >= 15 && variety >= 2) return { label: 'Fair', value: 2 }
  return { label: 'Weak', value: 1 }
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
    { label: 'Outgoing mail (SMTP)', value: `${host}, port ${submission.starttls_port}, STARTTLS` },
    { label: 'Outgoing mail (SMTP over TLS)', value: `${host}, port ${submission.implicit_tls_port}, SSL/TLS` },
  ]
}

export function mailAppSettings(address: string, mail: ClientSchema['ClientMailOverview']) {
  const { host, submission } = mail
  return [
    { label: 'Username', value: address },
    { label: 'Incoming mail (IMAP)', value: `${host}, port 993, SSL/TLS` },
    { label: 'Incoming mail (POP3)', value: `${host}, port 995, SSL/TLS` },
    ...smtpSettings(host, submission),
  ]
}
