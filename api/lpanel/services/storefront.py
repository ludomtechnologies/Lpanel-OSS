import re
from html import escape

from lpanel.config import Settings
from lpanel.license import release_directory
from lpanel.services.site_settings import SiteSettingsView

_METADATA = re.compile(
    r"<!-- landing metadata -->.*?<!-- /landing metadata -->", re.DOTALL
)


def storefront_html(site: SiteSettingsView, config: Settings) -> str:
    template = (release_directory() / "web/landing/index.html").read_text(
        encoding="utf-8"
    )
    title = escape(f"{site.hero_headline} | {site.brand_name}")
    description = escape(" ".join(site.hero_subheadline.split()))
    brand = escape(site.brand_name)
    url = escape(f"https://{config.landing_domain}/")
    metadata = (
        f"<title>{title}</title>\n"
        f'<meta name="description" content="{description}">\n'
        '<meta property="og:type" content="website">\n'
        f'<meta property="og:title" content="{title}">\n'
        f'<meta property="og:description" content="{description}">\n'
        f'<meta property="og:site_name" content="{brand}">\n'
        f'<meta property="og:url" content="{url}">\n'
        f'<link rel="canonical" href="{url}">'
    )
    return _METADATA.sub(lambda _: metadata, template, count=1)
