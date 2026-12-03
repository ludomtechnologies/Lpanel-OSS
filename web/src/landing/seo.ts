import type { PublicSite } from './api'

export function updateLandingHead(site: PublicSite, title: string, home: boolean) {
  const document = globalThis.document
  document.title = title
  document.querySelector('meta[name="description"]')?.setAttribute('content', site.hero_subheadline)
  document.querySelector('meta[property="og:title"]')?.setAttribute('content', title)
  document.querySelector('meta[property="og:description"]')?.setAttribute('content', site.hero_subheadline)
  document.querySelector('meta[property="og:site_name"]')?.setAttribute('content', site.brand_name)
  const previous = document.getElementById('landing-organization')
  if (!home) {
    previous?.remove()
    return
  }
  const organization = previous ?? document.createElement('script')
  organization.id = 'landing-organization'
  organization.setAttribute('type', 'application/ld+json')
  organization.textContent = JSON.stringify({
    '@context': 'https://schema.org',
    '@type': 'Organization',
    name: site.brand_name,
    url: new URL('/', globalThis.location.href).href,
    ...(site.logo_url && { logo: site.logo_url }),
    ...(site.contact_email && { email: site.contact_email }),
  })
  if (!previous) document.head.append(organization)
}
