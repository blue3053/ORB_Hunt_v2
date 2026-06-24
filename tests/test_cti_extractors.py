import pytest
from pathlib import Path
from datetime import datetime, timezone
from pypdf import PdfWriter
from orbhunt.cti.ioc_extractors import extract_iocs_from_file

def test_extract_iocs_from_pdf_fbi(tmp_path):
    # Setup mock FBI Joint Advisory PDF
    pdf_file = tmp_path / "fbi_advisory.pdf"
    writer = PdfWriter()
    
    # Let's write a simple PDF file to satisfy existence check
    writer.add_blank_page(width=72, height=72)
    with open(pdf_file, "wb") as f:
        writer.write(f)

    # Mock PdfReader behavior
    import pypdf
    original_extract_text = pypdf.PageObject.extract_text
    
    # We force page 0 extract_text to return the FBI pattern
    pypdf.PageObject.extract_text = lambda self: "Appendix A Table 4: test-c2.w8510.com   198.51.100.42   10/12/2023"
    
    try:
        source_meta = {
            "source_id": "fbi_pdf",
            "source_type": "pdf"
        }
        records = extract_iocs_from_file(str(pdf_file), source_meta)
        
        # Verify both domain and IP are extracted
        assert len(records) == 2
        
        # Validate values and first_seen date parsing
        domain_rec = next(r for r in records if r["indicator_value"] == "test-c2.w8510.com")
        ip_rec = next(r for r in records if r["indicator_value"] == "198.51.100.42")
        
        assert domain_rec["first_seen"] == "2023-10-12T00:00:00+00:00"
        assert ip_rec["first_seen"] == "2023-10-12T00:00:00+00:00"
        
    finally:
        # Restore original function
        pypdf.PageObject.extract_text = original_extract_text


def test_extract_iocs_from_pdf_general(tmp_path):
    pdf_file = tmp_path / "general_report.pdf"
    writer = PdfWriter()
    writer.add_blank_page(width=72, height=72)
    with open(pdf_file, "wb") as f:
        writer.write(f)

    import pypdf
    original_extract_text = pypdf.PageObject.extract_text
    # Return general IP and domain
    pypdf.PageObject.extract_text = lambda self: "Indicator discovered: 198.51.100.55 and malicious-c2.net"
    
    try:
        source_meta = {
            "source_id": "other_pdf",
            "source_type": "pdf"
        }
        records = extract_iocs_from_file(str(pdf_file), source_meta)
        
        values = [r["indicator_value"] for r in records]
        assert "198.51.100.55" in values
        assert "malicious-c2.net" in values
        
    finally:
        pypdf.PageObject.extract_text = original_extract_text


def test_extract_iocs_from_html(tmp_path):
    html_file = tmp_path / "blog_post.html"
    
    # Write sample HTML with script tags, boilerplate domains, and valid IOCs
    html_content = """
    <html>
    <head><style>body { background: black; }</style></head>
    <body>
        <script>console.log("ignore me");</script>
        <div class="content">
            <p>We detected active C2 nodes at 203.0.113.88 and domain malicious-router[.]net.</p>
            <p>For more details, visit our website <a href="https://sekoia.io">sekoia.io</a> or our github at github.com.</p>
            <p>Payload hash: 8a5f329910d64a2f8f7c9e011234abcd5678ef015678abcd1234ef0123456789</p>
        </div>
    </body>
    </html>
    """
    
    with open(html_file, "w", encoding="utf-8") as f:
        f.write(html_content)
        
    source_meta = {
        "source_id": "sekoia_html",
        "source_type": "html"
    }
    
    records = extract_iocs_from_file(str(html_file), source_meta)
    
    values = [r["indicator_value"] for r in records]
    
    # Validate expected IOC extraction
    assert "203.0.113.88" in values
    assert "malicious-router.net" in values  # should be refanged
    assert "8a5f329910d64a2f8f7c9e011234abcd5678ef015678abcd1234ef0123456789" in values
    
    # Verify ignored domains are NOT in extracted values
    assert "sekoia.io" not in values
    assert "github.com" not in values
