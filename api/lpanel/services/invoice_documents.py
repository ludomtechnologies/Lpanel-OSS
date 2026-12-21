from html import escape
from io import BytesIO

from reportlab.lib.styles import getSampleStyleSheet  # type: ignore[import-untyped]
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer  # type: ignore[import-untyped]

from lpanel.models import BillingInvoice
from lpanel.services import billing


def _amount(cents: int, currency: str) -> str:
    units, fraction = divmod(cents, 100)
    return f"{currency} {units:,}.{fraction:02}"


def _fields(invoice: BillingInvoice) -> list[tuple[str, str]]:
    period = (
        f"{invoice.period_start} to {invoice.period_end}"
        if invoice.period_start is not None
        else "Starts when hosting is provisioned"
    )
    return [
        ("From", invoice.issuer_name),
        ("Bill to", f"{invoice.customer_name} ({invoice.customer_email})"),
        ("Issued", invoice.issued_at.date().isoformat()),
        ("Due", invoice.due_on.isoformat()),
        (
            "Billing term",
            "One month" if invoice.billing_period == "monthly" else "One year",
        ),
        ("Service period", period),
        ("Status", billing.status(invoice).title()),
        ("Plan", invoice.description),
        ("Quantity", "1"),
        ("Subtotal", _amount(invoice.subtotal_cents, invoice.currency)),
        (
            f"Tax ({invoice.tax_basis_points / 100:g}%)",
            _amount(invoice.tax_cents, invoice.currency),
        ),
        ("Total", _amount(invoice.total_cents, invoice.currency)),
    ]


def _title(invoice: BillingInvoice) -> str:
    suffix = " (test mode)" if invoice.test_mode else ""
    return f"Invoice {billing.invoice_number(invoice)}{suffix}"


def supports_pdf(invoice: BillingInvoice) -> bool:
    # The bundled PDF fonts use WinAnsi. Preserve names the fonts can't render
    # by serving the UTF-8 invoice when any field is outside that encoding.
    try:
        for _, value in _fields(invoice):
            value.encode("cp1252")
    except UnicodeEncodeError:
        return False
    return True


def render_html(invoice: BillingInvoice) -> str:
    title = escape(_title(invoice))
    fields = "".join(
        f"<dt>{escape(label)}</dt><dd>{escape(value)}</dd>"
        for label, value in _fields(invoice)
    )
    note = (
        ""
        if supports_pdf(invoice)
        else "<p>HTML preserves all characters on this invoice.</p>"
    )
    return (
        f'<!doctype html><html lang="en"><meta charset="utf-8">'
        f'<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{title}</title><main><h1>{title}</h1>{note}<dl>{fields}</dl></main></html>"
    )


def render_pdf(invoice: BillingInvoice) -> bytes:
    output = BytesIO()
    styles = getSampleStyleSheet()
    title = _title(invoice)
    story = [Paragraph(escape(title), styles["Title"]), Spacer(1, 14)]
    for label, value in _fields(invoice):
        printable = "".join(char if char.isprintable() else " " for char in value)
        story.append(
            Paragraph(
                f"<b>{escape(label)}</b>  {escape(printable)}", styles["BodyText"]
            )
        )
        story.append(Spacer(1, 8))
    SimpleDocTemplate(output, title=title).build(story)
    return output.getvalue()
