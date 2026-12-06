import io
import zipfile
import pytest

from docx import Document
from PIL import Image, ImageDraw, ImageFont

from service import _run, _validate_docx


def _docx_bytes(with_image=False):
    doc=Document()
    doc.core_properties.author="Source Person"
    doc.core_properties.title="Sensitive report"
    doc.add_paragraph("Contact Person: Priya Shah")
    doc.add_paragraph("Email: priya.test@example.com | Phone: +91 9876543210")
    table=doc.add_table(rows=1,cols=1)
    table.cell(0,0).text="Account: ABCDE1234F"
    doc.sections[0].header.paragraphs[0].text="Owner: Priya Shah"
    doc.sections[0].footer.paragraphs[0].text="Contact priya.test@example.com"
    if with_image:
        image=Image.new("RGB",(900,180),"white")
        draw=ImageDraw.Draw(image)
        draw.text((20,25),"PAN CARD  DATE OF BIRTH",fill="black",font=ImageFont.load_default(size=42))
        blob=io.BytesIO();image.save(blob,format="JPEG")
        doc.add_picture(io.BytesIO(blob.getvalue()))
    out=io.BytesIO();doc.save(out);return out.getvalue()


def _paragraph_text(path):
    d=Document(io.BytesIO(path))
    result=[p.text for p in d.paragraphs]
    for table in d.tables:
        result.extend(cell.text for row in table.rows for cell in row.cells)
    for section in d.sections:
        result.extend(p.text for p in section.header.paragraphs)
        result.extend(p.text for p in section.footer.paragraphs)
    return "\n".join(result)


def test_analysis_and_masked_copy_cover_document_tables_and_headers():
    original=_docx_bytes()
    _,analysis=_run(original,analysis_only=True,redact_images=False)
    kinds={e.type.value for e in analysis.entities}
    assert {"PERSON","EMAIL","PHONE","PAN"}<=kinds
    output,stats=_run(original,selected_types={"PERSON","EMAIL","PHONE","PAN"},mode="mask")
    text=_paragraph_text(output)
    assert "priya.test@example.com" not in text.casefold()
    assert "Priya Shah" not in text
    assert "[REDACTED: EMAIL]" in text
    assert len(stats.entities)>=4
    assert _paragraph_text(original).find("priya.test@example.com")>=0
    assert Document(io.BytesIO(output)).core_properties.author==""
    assert Document(io.BytesIO(output)).core_properties.title==""
    with zipfile.ZipFile(io.BytesIO(output)) as package:
        assert not any(name.casefold().startswith("customxml/") for name in package.namelist())


def test_selected_categories_leave_other_categories_for_explicit_policy():
    output,stats=_run(_docx_bytes(),selected_types={"EMAIL"},mode="mask")
    text=_paragraph_text(output)
    assert "priya.test@example.com" not in text.casefold()
    assert "+91 9876543210" in text
    assert "Priya Shah" in text
    assert all(e.type.value=="EMAIL" for e in stats.entities)


def test_redaction_verification_ignores_entity_labels_inside_mask_markers():
    from fastapi import HTTPException
    from app.models.entity import PIIEntity,PIIType
    from service import _verify_removed_values
    doc=Document();doc.add_paragraph("Contact Person: [REDACTED: PERSON]; [REDACTED: EMAIL]: [REDACTED: EMAIL]")
    out=io.BytesIO();doc.save(out)
    entity=PIIEntity(PIIType.PERSON,"Email",0,5,.99,"context")
    _verify_removed_values(out.getvalue(),[entity])
    leaked=Document();leaked.add_paragraph("Email: priya.test@example.com")
    raw=io.BytesIO();leaked.save(raw)
    try:
        _verify_removed_values(raw.getvalue(),[entity])
    except HTTPException as exc:
        assert exc.status_code==422
    else:
        raise AssertionError("Verification must reject a source value that remains in the copy")


def test_sensitive_scanned_image_is_redacted_and_media_stays_valid():
    raw=_docx_bytes(with_image=True)
    output,stats=_run(raw,selected_types={"EMAIL"},mode="mask",redact_images=True)
    assert stats.embedded_images==1
    assert stats.sensitive_images==1
    assert stats.redacted_images==1
    with zipfile.ZipFile(io.BytesIO(output)) as archive:
        media=next(name for name in archive.namelist() if name.startswith("word/media/"))
        image=Image.open(io.BytesIO(archive.read(media)))
        assert image.format=="JPEG"


def test_unsafe_embedded_package_is_rejected_without_processing():
    raw=_docx_bytes()
    with zipfile.ZipFile(io.BytesIO(raw)) as src:
        entries=[(item.filename,src.read(item.filename)) for item in src.infolist()]
    out=io.BytesIO()
    with zipfile.ZipFile(out,"w",zipfile.ZIP_DEFLATED) as dest:
        for name,data in entries: dest.writestr(name,data)
        dest.writestr("word/embeddings/secret.xlsx",b"not actually a workbook")
    try:
        _validate_docx(out.getvalue())
    except Exception as exc:
        assert getattr(exc,"status_code",None)==415
    else:
        raise AssertionError("Embedded workbook must be rejected to avoid an unscanned PII leak")


def test_duplicate_zip_members_are_rejected():
    raw=_docx_bytes()
    with zipfile.ZipFile(io.BytesIO(raw)) as src:
        entries=[(item.filename,src.read(item.filename)) for item in src.infolist()]
    out=io.BytesIO()
    with zipfile.ZipFile(out,"w",zipfile.ZIP_DEFLATED) as dest:
        for name,data in entries: dest.writestr(name,data)
        with pytest.warns(UserWarning,match="Duplicate name"):
            dest.writestr("word/document.xml",b"<duplicate/>")
    try:
        _validate_docx(out.getvalue())
    except Exception as exc:
        assert getattr(exc,"status_code",None)==415
    else:
        raise AssertionError("Duplicate package members must be rejected")


def test_decoded_image_pixel_limit_fails_closed(monkeypatch):
    raw=_docx_bytes(with_image=True)
    monkeypatch.setattr(Image,"MAX_IMAGE_PIXELS",10)
    try:
        _run(raw,selected_types={"EMAIL"},mode="mask",redact_images=True)
    except Exception as exc:
        assert getattr(exc,"status_code",None)==422
    else:
        raise AssertionError("Oversized decoded images must fail closed")
