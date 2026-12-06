"""Private in-network PII analysis/redaction service for AegisVault DOCX documents."""
from __future__ import annotations

import base64
import io
import json
import logging
import re
import secrets
import tempfile
import threading
import zipfile
from pathlib import Path
from lxml import etree as ET

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import Response

from app.detectors.context_registry import DetectorPipeline
from app.models.entity import PIIType
from app.processors.docx_processor import DocxProcessor
from app.processors.text_processor import TextProcessor
from app.pseudonymization.mapper import Pseudonymizer

MAX_INPUT = 10 * 1024 * 1024
MAX_OUTPUT = 20 * 1024 * 1024
MAX_EXPANDED = 64 * 1024 * 1024
MAX_PARTS = 4096
ENGINE_VERSION = "PII-Redaction-Tools@3aa5e917868100934bd41ba8f6aeb663643316a8"
BLOCKED_PARTS = (
    "word/embeddings/", "word/charts/", "word/diagrams/", "word/activex/",
    "word/altchunks/", "word/webextensions/", "vbaproject.bin",
)

logging.getLogger("uvicorn.access").setLevel(logging.WARNING)
logging.getLogger("redaction.engine").addHandler(logging.NullHandler())

# A single worker lock prevents the document-wide name catalog from crossing requests.
# The detector pipeline and NER model are initialized once and the lock serializes jobs.
_JOB_LOCK = threading.Lock()
_TEXT = TextProcessor(DetectorPipeline())
app = FastAPI(title="AegisVault PII Redactor", version="1.0.0", docs_url=None, redoc_url=None)


class _ParagraphParent:
    def __init__(self, part):
        self.part = part


def _validate_docx(raw: bytes) -> None:
    if not raw or len(raw) > MAX_INPUT or not zipfile.is_zipfile(io.BytesIO(raw)):
        raise HTTPException(415, "Redaction supports valid DOCX files up to 10 MiB")
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            items=archive.infolist()
            names={x.filename.casefold() for x in items}
            if len(items)>MAX_PARTS or len(names)!=len(items) or "[content_types].xml" not in names or "word/document.xml" not in names:
                raise HTTPException(415, "This is not a supported DOCX package")
            if sum(x.file_size for x in items)>MAX_EXPANDED:
                raise HTTPException(413, "The expanded DOCX exceeds the redaction limit")
            for item in items:
                name=item.filename.replace("\\","/")
                if name.startswith("/") or any(p==".." for p in name.split("/")) or item.flag_bits & 1:
                    raise HTTPException(415, "The DOCX contains an unsafe package member")
                if any(part in name.casefold() for part in BLOCKED_PARTS):
                    raise HTTPException(415, "This DOCX contains embedded or active content that must be removed before redaction")
            bad=archive.testzip()
            if bad:
                raise HTTPException(415, "The DOCX package failed its integrity check")
    except zipfile.BadZipFile as exc:
        raise HTTPException(415,"Invalid DOCX package") from exc


def _unwrap_revisions(document) -> None:
    for part in document.part.package.parts:
        element=getattr(part,"element",None)
        if element is None or not hasattr(element,"xpath"):
            continue
        for node in element.xpath(".//w:del | .//w:moveFrom"):
            parent=node.getparent()
            if parent is not None: parent.remove(node)
        for node in element.xpath(".//w:ins | .//w:moveTo"):
            parent=node.getparent()
            if parent is None: continue
            for child in list(node):
                node.addprevious(child)
            parent.remove(node)
        for node in element.xpath(".//w:instrText | .//w:delText"):
            parent=node.getparent()
            if parent is not None: parent.remove(node)


def _run(raw: bytes, *, selected_types=None, mode="pseudonymize", threshold=.80, redact_images=True, analysis_only=False):
    _validate_docx(raw)
    with _JOB_LOCK, tempfile.TemporaryDirectory(prefix="aegis-redaction-") as tmp:
        source=Path(tmp)/"source.docx"; target=Path(tmp)/"result.docx"
        source.write_bytes(_strip_custom_xml(raw))
        try:
            from docx import Document
            doc=Document(str(source))
            _unwrap_revisions(doc)
            doc.save(str(source))
        except Exception as exc:
            raise HTTPException(415,"The DOCX could not be safely opened for redaction") from exc
        _TEXT.threshold=threshold
        processor=DocxProcessor(
            _TEXT,Pseudonymizer(secrets.randbits(32)),selected_types=selected_types,
            mode=mode,redact_images=redact_images,analysis_only=analysis_only,strict_media=True,
        )
        try:
            stats=processor.process(source,target)
            _sanitize_package(target)
            output=target.read_bytes()
            if len(output)>MAX_OUTPUT:
                raise HTTPException(413,"The redacted DOCX exceeds the output limit")
            _validate_docx(output)
            if not analysis_only:
                _verify_removed_values(output,stats.entities)
                _verify_redacted_media(raw,output,stats.redacted_image_parts)
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(422,"Redaction could not safely process this DOCX; no derivative was created") from exc
        return output,stats


def _sanitize_package(path: Path) -> None:
    temp=path.with_suffix(".sanitized.docx")
    with zipfile.ZipFile(path,"r") as source, zipfile.ZipFile(temp,"w",zipfile.ZIP_DEFLATED) as target:
        for item in source.infolist():
            name=item.filename
            if name.casefold().startswith("docprops/thumbnail"):
                continue
            data=source.read(name)
            if name.endswith(".rels") or name.casefold().endswith(".xml"):
                try:
                    root=ET.fromstring(data,parser=ET.XMLParser(resolve_entities=False,no_network=True,huge_tree=False))
                    if name.endswith(".rels"):
                        for child in list(root):
                            target_rel=child.attrib.get("Target","").replace("\\","/").casefold()
                            if child.attrib.get("TargetMode","").casefold()=="external" or "customxml/" in target_rel or target_rel.endswith("thumbnail.jpeg"):
                                root.remove(child)
                    if name.casefold()=="[content_types].xml":
                        for child in list(root):
                            if child.attrib.get("PartName","").casefold().startswith("/docprops/thumbnail"):
                                root.remove(child)
                    if name.casefold() in {"docprops/core.xml","docprops/app.xml","docprops/custom.xml"}:
                        for node in root.iter():
                            if node.text and node.text.strip(): node.text=""
                            for key in list(node.attrib):
                                if key.rsplit("}",1)[-1].casefold() in {"author","initials","lastmodifiedby","title","descr"}:
                                    node.attrib[key]=""
                    parents={child:parent for parent in root.iter() for child in list(parent)}
                    for node in list(root.iter()):
                        if node.tag.rsplit("}",1)[-1] in {"del","moveFrom"}:
                            parent=parents.get(node)
                            if parent is not None: parent.remove(node)
                        for key in list(node.attrib):
                            if key.rsplit("}",1)[-1].casefold() in {"author","initials","lastmodifiedby","descr","title"}:
                                node.attrib[key]=""
                    data=ET.tostring(root,encoding="utf-8",xml_declaration=True)
                except ET.ParseError:
                    pass
            target.writestr(item,data)
    temp.replace(path)


def _strip_custom_xml(raw: bytes) -> bytes:
    """Remove non-rendered custom XML data and its package references before parsing."""
    source=io.BytesIO(raw); output=io.BytesIO()
    with zipfile.ZipFile(source,"r") as zin, zipfile.ZipFile(output,"w",zipfile.ZIP_DEFLATED) as zout:
        removed={name for name in zin.namelist() if name.replace("\\","/").casefold().startswith("customxml/")}
        for item in zin.infolist():
            name=item.filename.replace("\\","/")
            if item.filename in removed:
                continue
            data=zin.read(item.filename)
            if name.casefold().endswith(".rels") or name.casefold()=="[content_types].xml":
                try:
                    root=ET.fromstring(data,parser=ET.XMLParser(resolve_entities=False,no_network=True,huge_tree=False))
                    for child in list(root):
                        target=child.attrib.get("Target","").replace("\\","/").casefold()
                        part=child.attrib.get("PartName","").lstrip("/").casefold()
                        if "customxml/" in target or part.startswith("customxml/"):
                            root.remove(child)
                    data=ET.tostring(root,encoding="utf-8",xml_declaration=True)
                except ET.ParseError:
                    raise HTTPException(415,"The DOCX custom XML package metadata is malformed")
            zout.writestr(item,data)
    return output.getvalue()


def _xml_values(raw: bytes):
    try:
        root=ET.fromstring(raw,parser=ET.XMLParser(resolve_entities=False,no_network=True,huge_tree=False))
    except ET.ParseError:
        return []
    values=[]
    for node in root.iter():
        if node.text: values.append(node.text)
        values.extend(str(v) for v in node.attrib.values())
    return values


def _verify_removed_values(output: bytes, entities) -> None:
    with zipfile.ZipFile(io.BytesIO(output)) as archive:
        for name in archive.namelist():
            for entity in entities:
                value=entity.value.strip().casefold()
                if value and value in name.casefold():
                    raise HTTPException(422,"Verification found source text in a package path; no derivative was created")
            if not name.casefold().endswith((".xml",".rels")):
                continue
            values=_xml_values(archive.read(name))
            # Type labels are part of redaction markers (for example, masking the
            # contextual entity "Email" produces `[REDACTED: PERSON]`). Remove the
            # marker before searching so its label cannot look like surviving source.
            values=[re.sub(r"\[REDACTED:\s*[A-Z_]+\]","",value,flags=re.IGNORECASE) for value in values]
            joined="".join(values).casefold()
            for entity in entities:
                value=entity.value.strip().casefold()
                if value and (value in joined or any(value in v.casefold() for v in values)):
                    raise HTTPException(422,"Verification found source text remaining in the redacted copy; no derivative was created")


def _verify_redacted_media(source: bytes, output: bytes, names: list[str]) -> None:
    if not names: return
    with zipfile.ZipFile(io.BytesIO(source)) as original, zipfile.ZipFile(io.BytesIO(output)) as result:
        for name in names:
            if name not in result.namelist() or original.read(name)==result.read(name):
                raise HTTPException(422,"Verification found an embedded image that was not changed; no derivative was created")


def _metadata(stats,threshold,mode,types):
    return {
        "engine":ENGINE_VERSION,"mode":mode,"threshold":threshold,"selected_types":sorted(types),
        "entity_counts":stats.counts,"entity_total":len(stats.entities),"paragraphs_scanned":stats.paragraphs,
        "tables_scanned":stats.tables,"table_cells_scanned":stats.table_cells,
        "headers_scanned":stats.headers,"footers_scanned":stats.footers,
        "embedded_images":stats.embedded_images,"ocr_images":stats.ocr_images,
        "sensitive_images":stats.sensitive_images,"redacted_images":stats.redacted_images,
    }


@app.get("/health")
def health():
    return {"status":"ok","service":"aegisvault-pii-redactor","engine":ENGINE_VERSION}


@app.post("/analyze")
async def analyze(file: UploadFile=File(...),threshold:float=Form(.80)):
    if not .50<=threshold<=.99: raise HTTPException(422,"Confidence threshold must be between 0.50 and 0.99")
    raw=await file.read(MAX_INPUT+1); await file.close()
    _validate_docx(raw)
    _,stats=_run(raw,threshold=threshold,redact_images=False,analysis_only=True)
    if len(stats.entities)>5000: raise HTTPException(413,"More than 5,000 findings were detected; split the document for review")
    findings=[{
        "type":e.type.value,"value":e.value,"start":e.start,"end":e.end,
        "confidence":round(e.confidence,3),"source":e.source,
        "location":e.context.location,"block_id":e.context.block_id,
    } for e in stats.entities]
    return {"metadata":_metadata(stats,threshold,"analysis",set()),"findings":findings}


@app.post("/redact")
async def redact(
    file:UploadFile=File(...),
    selected_types:str=Form(...),
    mode:str=Form("mask"),
    threshold:float=Form(.80),
    redact_images:bool=Form(True),
):
    if mode not in {"mask","pseudonymize"}: raise HTTPException(422,"Mode must be mask or pseudonymize")
    if not .50<=threshold<=.99: raise HTTPException(422,"Confidence threshold must be between 0.50 and 0.99")
    try:
        decoded=json.loads(selected_types)
        if not isinstance(decoded,list) or any(not isinstance(x,str) for x in decoded): raise ValueError()
        types=set(decoded)
    except Exception as exc: raise HTTPException(422,"Selected PII types must be a JSON array") from exc
    allowed={x.value for x in PIIType if x.value!="IMAGE"}
    if not types<=allowed: raise HTTPException(422,"Select supported PII categories")
    raw=await file.read(MAX_INPUT+1); await file.close()
    if not types and not redact_images: raise HTTPException(422,"Select PII categories or enable sensitive-image redaction")
    output,stats=_run(raw,selected_types=types,mode=mode,threshold=threshold,redact_images=redact_images)
    report=_metadata(stats,threshold,mode,types)
    encoded=base64.urlsafe_b64encode(json.dumps(report,separators=(",",":")).encode()).decode().rstrip("=")
    return Response(output,media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",headers={
        "X-Aegis-Redaction-Metadata":encoded,
        "Content-Disposition":"attachment; filename=redacted.docx",
        "Cache-Control":"no-store",
    })
