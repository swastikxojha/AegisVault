from __future__ import annotations

import io
import logging
import zipfile
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from docx import Document
from docx.text.paragraph import Paragraph
from app.detectors.base import DetectionContext
from app.processors.run_processor import apply_replacements_to_paragraph
from app.processors.image_processor import ImageProcessor


@dataclass
class ProcessingStats:
    paragraphs: int=0
    tables: int=0
    table_cells: int=0
    headers: int=0
    footers: int=0
    embedded_images: int=0
    ocr_images: int=0
    sensitive_images: int=0
    redacted_images: int=0
    redacted_image_parts: list[str]=field(default_factory=list)
    entities: list=field(default_factory=list)
    warnings: list[str]=field(default_factory=list)

    def add_entities(self, entities):
        self.entities.extend(entities)

    @property
    def counts(self):
        return dict(Counter(e.type.value for e in self.entities))


class DocxProcessor:
    def __init__(self, text_processor, pseudonymizer, logger=None, selected_types=None, mode="pseudonymize", redact_images=True, analysis_only=False, strict_media=False):
        self.text_processor=text_processor
        self.pseudonymizer=pseudonymizer
        self.image_processor=ImageProcessor(text_processor,strict=strict_media)
        self.logger=logger or logging.getLogger(__name__)
        self.selected_types=None if selected_types is None else set(selected_types)
        if mode not in {"mask", "pseudonymize"}:
            raise ValueError("Unsupported redaction mode")
        self.mode=mode
        self.redact_images=redact_images
        self.analysis_only=analysis_only

    def process(self, input_path: str | Path, output_path: str | Path) -> ProcessingStats:
        input_path=Path(input_path); output_path=Path(output_path)
        output_path.parent.mkdir(parents=True,exist_ok=True)
        doc=Document(str(input_path))
        stats=ProcessingStats()

        # Visit every WordprocessingML paragraph in the package, including nested tables,
        # comments, notes, headers/footers, and text boxes. Never trust high-level body-only APIs.
        paragraphs=[]
        for part in doc.part.package.parts:
            element=getattr(part,"element",None)
            if element is None or not hasattr(element,"xpath"):
                continue
            part_name=str(part.partname)
            for index,p_xml in enumerate(element.xpath(".//w:p")):
                paragraphs.append((part_name,index,Paragraph(p_xml,_ParagraphParent(part))))
        prime_texts=[p.text for _,_,p in paragraphs if p.text]
        self.text_processor.prime(prime_texts)

        stats.tables=len(doc.tables)
        for ti,t in enumerate(doc.tables):
            for ri,row in enumerate(t.rows):
                for ci,cell in enumerate(row.cells):
                    stats.table_cells += 1
        stats.paragraphs=len(paragraphs)
        for part_name,index,p in paragraphs:
            low=part_name.casefold()
            if "header" in low:
                location="header"; stats.headers += 1
            elif "footer" in low:
                location="footer"; stats.footers += 1
            elif "comment" in low:
                location="comment"
            elif "footnote" in low or "endnote" in low:
                location="note"
            elif p._p.xpath("ancestor::w:tc"):
                location="table"
            elif "document.xml" in low:
                location="body"
            else:
                location="other"
            self._process_paragraph(p, DetectionContext(location=location, block_id=f"{part_name}:{index}"), stats)

        # Remove tracked/deleted revisions so hidden historical text cannot survive in the copy.
        for part in doc.part.package.parts:
            element=getattr(part,"element",None)
            if element is not None and hasattr(element,"xpath"):
                for node in element.xpath(".//w:del | .//w:moveFrom"):
                    parent=node.getparent()
                    if parent is not None: parent.remove(node)
        # Do not carry author names or free-form source metadata into a redacted derivative.
        props=doc.core_properties
        for field_name in ("title","subject","author","keywords","comments","last_modified_by","category","identifier","language","version"):
            try: setattr(props,field_name,"")
            except (AttributeError,ValueError): pass

        # python-docx saves XML; afterwards replace media parts directly so floating/anchored images remain positioned.
        temp=output_path.with_suffix(".text.docx")
        doc.save(str(temp))
        self._process_embedded_images(temp, output_path, stats)
        temp.unlink(missing_ok=True)
        return stats

    def _process_paragraph(self, paragraph, context, stats):
        text=paragraph.text or ""
        if not text.strip():
            return
        entities=self.text_processor.detect(text, context)
        if not entities:
            return
        selected=[e for e in entities if self.selected_types is None or e.type.value in self.selected_types]
        if not selected:
            return
        stats.add_entities(selected)
        if self.analysis_only:
            return
        replacements=[(e,"[REDACTED: "+e.type.value+"]" if self.mode=="mask" else self.pseudonymizer.replacement_for(e)) for e in selected]
        apply_replacements_to_paragraph(paragraph, replacements)

    def _process_embedded_images(self, docx_path: Path, output_path: Path, stats: ProcessingStats):
        buf=io.BytesIO()
        with zipfile.ZipFile(docx_path, "r") as zin:
            media_names=[n for n in zin.namelist() if n.startswith("word/media/")]
            stats.embedded_images=len(media_names)
            replaced={}
            for name in media_names:
                raw=zin.read(name)
                result, out=self.image_processor.analyze_bytes(name, raw)
                if result.ocr_text:
                    stats.ocr_images += 1
                if result.sensitive:
                    stats.sensitive_images += 1
                if result.sensitive and self.redact_images:
                    stats.redacted_images += 1
                    stats.redacted_image_parts.append(name)
                    replaced[name]=out
                    self.logger.info("Redacted embedded image: %s", name)
            with zipfile.ZipFile(output_path, "w", compression=zipfile.ZIP_DEFLATED) as zout:
                for item in zin.infolist():
                    data=replaced.get(item.filename, zin.read(item.filename))
                    zout.writestr(item, data)


class _ParagraphParent:
    """Minimal python-docx parent adapter for Word paragraphs in non-body package parts."""
    def __init__(self,part): self.part=part
