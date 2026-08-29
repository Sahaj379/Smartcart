from xhtml2pdf import pisa
from io import BytesIO


def generate_pdf(template_html):
    """
    Convert HTML string to PDF bytes.
    Returns PDF object if successful, otherwise None.
    """
    pdf = BytesIO()
    pisa_status = pisa.CreatePDF(template_html, dest=pdf)

    if pisa_status.err:
        return None

    return pdf


