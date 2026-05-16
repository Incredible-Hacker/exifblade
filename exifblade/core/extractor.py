"""
ExifBlade - Extractor Module
Extracts metadata from JPG, PNG, PDF, DOCX, MP3 files
"""

import os
from pathlib import Path
from typing import List, Dict, Any, Optional
import mimetypes

from ..models import ExtractionResult, MetadataFinding, FileInfo

# ─── Suspicious keyword detection ───────────────────────────────────────────
SUSPICIOUS_PATTERNS = [
    "<script", "javascript:", "onerror=", "onload=", "alert(",
    "eval(", "document.cookie", "fetch(", "XMLHttpRequest",
    "' OR '", "' AND '", "UNION SELECT", "DROP TABLE", "1=1",
    "{{", "}}", "${", "<%=",
    "<!ENTITY", "SYSTEM", "file:///", "/etc/passwd", "cmd.exe",
    "|whoami", ";id;", "`id`", "$(id)", "../", "..\\",
    "powershell", "base64", "exec(", "system(",
]


def detect_suspicious(tag: str, value: Any) -> Optional[MetadataFinding]:
    """Check a metadata value for suspicious patterns."""
    val_str = str(value).lower()
    found_patterns = []
    for pattern in SUSPICIOUS_PATTERNS:
        if pattern.lower() in val_str:
            found_patterns.append(pattern)
    
    if found_patterns:
        return MetadataFinding(
            tag=tag,
            value=str(value),
            patterns=found_patterns,
            severity="HIGH" if any(p in val_str for p in ["<script", "UNION", "SYSTEM", "exec("]) else "MEDIUM"
        )
    return None


def get_file_info(filepath: str) -> FileInfo:
    """Get basic file information."""
    path = Path(filepath)
    mime_type, _ = mimetypes.guess_type(filepath)
    return FileInfo(
        filename=path.name,
        format=path.suffix.lstrip('.').upper(),
        size_bytes=os.path.getsize(filepath),
        mime_type=mime_type
    )


def extract_jpg(filepath: str, deep: bool, result: ExtractionResult):
    try:
        from PIL import Image
        from PIL.ExifTags import TAGS, GPSTAGS, IFD

        img = Image.open(filepath)
        result.file_info.width = img.width
        result.file_info.height = img.height

        # Advanced EXIF extraction using getexif() and get_ifd()
        exif = img.getexif()
        
        # 1. Main IFD0 Tags
        ifd0_data = {}
        for tag_id, value in exif.items():
            tag_name = TAGS.get(tag_id, f"Tag_{tag_id}")
            ifd0_data[tag_name] = str(value)
            finding = detect_suspicious(f"IFD0 > {tag_name}", value)
            if finding: result.findings.append(finding)
        if ifd0_data:
            result.metadata["Image Info (IFD0)"] = ifd0_data

        # 2. Exif Sub-IFD (Technical details)
        try:
            exif_ifd = exif.get_ifd(IFD.Exif)
            if exif_ifd:
                exif_sub_data = {}
                for tag_id, value in exif_ifd.items():
                    tag_name = TAGS.get(tag_id, f"ExifTag_{tag_id}")
                    exif_sub_data[tag_name] = str(value)
                    finding = detect_suspicious(f"ExifSubIFD > {tag_name}", value)
                    if finding: result.findings.append(finding)
                if exif_sub_data:
                    result.metadata["Exif Technical Data"] = exif_sub_data
        except: pass

        # 3. GPS IFD
        try:
            gps_ifd = exif.get_ifd(IFD.GPSInfo)
            if gps_ifd:
                gps_data = {}
                for tag_id, value in gps_ifd.items():
                    tag_name = GPSTAGS.get(tag_id, f"GPSTag_{tag_id}")
                    gps_data[tag_name] = str(value)
                    finding = detect_suspicious(f"GPS > {tag_name}", value)
                    if finding: result.findings.append(finding)
                if gps_data:
                    result.metadata["GPS Information"] = gps_data
        except: pass

        # 4. Interop IFD
        try:
            interop_ifd = exif.get_ifd(IFD.Interop)
            if interop_ifd:
                interop_data = {TAGS.get(tid, tid): str(val) for tid, val in interop_ifd.items()}
                result.metadata["Interoperability Data"] = interop_data
        except: pass

        # PIL info (XMP, ICC, etc.)
        if img.info:
            extra = {}
            for k, v in img.info.items():
                if k in ["exif", "icc_profile"]: continue # skip raw binary
                if isinstance(v, bytes):
                    try: v = v.decode("utf-8", errors="replace")
                    except: v = v.hex()
                extra[str(k)] = str(v)
                finding = detect_suspicious(f"Extra > {k}", v)
                if finding: result.findings.append(finding)
            if extra:
                result.metadata["Additional Properties"] = extra

    except Exception as e:
        result.metadata["Error"] = {"Message": str(e)}


def extract_png(filepath: str, deep: bool, result: ExtractionResult):
    try:
        from PIL import Image
        img = Image.open(filepath)
        result.file_info.width = img.width
        result.file_info.height = img.height

        chunks = {}
        if img.info:
            for k, v in img.info.items():
                if isinstance(v, bytes):
                    try:
                        v = v.decode("utf-8", errors="replace")
                    except:
                        v = v.hex()
                chunks[str(k)] = str(v)
                finding = detect_suspicious(f"PNG Chunk > {k}", v)
                if finding:
                    result.findings.append(finding)

        if chunks:
            result.metadata["PNG Chunks"] = chunks

        try:
            exif_data = img.getexif()
            if exif_data:
                exif_dict = {str(k): str(v) for k, v in exif_data.items()}
                result.metadata["Embedded EXIF"] = exif_dict
                for k, v in exif_dict.items():
                    finding = detect_suspicious(f"Embedded EXIF > {k}", v)
                    if finding:
                        result.findings.append(finding)
        except:
            pass

    except Exception as e:
        result.metadata["Error"] = {"Message": str(e)}


def extract_pdf(filepath: str, deep: bool, result: ExtractionResult):
    try:
        import PyPDF2
        with open(filepath, "rb") as f:
            reader = PyPDF2.PdfReader(f)
            result.file_info.format = "PDF"
            
            info = reader.metadata
            if info:
                meta = {}
                for k, v in info.items():
                    key = str(k).lstrip("/")
                    meta[key] = str(v)
                    finding = detect_suspicious(f"PDF Meta > {key}", v)
                    if finding:
                        result.findings.append(finding)
                result.metadata["Document Metadata"] = meta

            result.metadata["Structure Info"] = {
                "Pages": len(reader.pages),
                "Encrypted": reader.is_encrypted,
            }

            if deep:
                js_found = []
                uris = []
                for page_num, page in enumerate(reader.pages):
                    if "/Annots" in page:
                        annots = page["/Annots"]
                        for annot in annots:
                            obj = annot.get_object()
                            if "/A" in obj:
                                action = obj["/A"].get_object()
                                if "/URI" in action:
                                    uri = str(action["/URI"])
                                    uris.append(uri)
                                    finding = detect_suspicious(f"Page {page_num+1} URI", uri)
                                    if finding: result.findings.append(finding)
                                if "/JS" in action:
                                    js = str(action["/JS"])
                                    js_found.append(f"Page {page_num+1}: {js[:100]}...")
                                    finding = detect_suspicious(f"Page {page_num+1} JS", js)
                                    if finding: result.findings.append(finding)

                if js_found:
                    result.metadata["Embedded JavaScript"] = {f"JS_{i}": v for i, v in enumerate(js_found)}
                if uris:
                    result.metadata["Embedded URIs"] = {f"URI_{i}": v for i, v in enumerate(uris)}

    except Exception as e:
        result.metadata["Error"] = {"Message": str(e)}


def extract_docx(filepath: str, deep: bool, result: ExtractionResult):
    try:
        from docx import Document
        import zipfile

        doc = Document(filepath)
        props = doc.core_properties
        
        core_props = {
            "Author": str(props.author or ""),
            "Last Modified By": str(props.last_modified_by or ""),
            "Created": str(props.created or ""),
            "Modified": str(props.modified or ""),
            "Title": str(props.title or ""),
            "Subject": str(props.subject or ""),
            "Comments": str(props.comments or ""),
            "Keywords": str(props.keywords or ""),
        }
        
        for k, v in core_props.items():
            finding = detect_suspicious(f"DOCX Prop > {k}", v)
            if finding: result.findings.append(finding)
        
        result.metadata["Core Properties"] = core_props

        if deep:
            with zipfile.ZipFile(filepath, "r") as z:
                names = z.namelist()
                macro_parts = [n for n in names if "vba" in n.lower() or "macro" in n.lower()]
                if macro_parts:
                    result.metadata["Macro/VBA Content"] = {f"Macro_{i}": v for i, v in enumerate(macro_parts)}
                    result.findings.append(MetadataFinding("DOCX Structure", "Macros detected", ["vba", "macro"], "HIGH"))

                ext_links = []
                for name in names:
                    if ".rels" in name:
                        content = z.read(name).decode("utf-8", errors="replace")
                        if "http" in content or "https" in content:
                            ext_links.append(f"{name}: external links")
                            finding = detect_suspicious(f"DOCX Rel > {name}", content)
                            if finding: result.findings.append(finding)
                if ext_links:
                    result.metadata["External Links"] = {f"Link_{i}": v for i, v in enumerate(ext_links)}

    except Exception as e:
        result.metadata["Error"] = {"Message": str(e)}


def extract_mp3(filepath: str, deep: bool, result: ExtractionResult):
    try:
        from mutagen.mp3 import MP3
        from mutagen.id3 import ID3, ID3NoHeaderError

        try:
            tags = ID3(filepath)
            id3_data = {}
            for tag, value in tags.items():
                val_str = str(value)
                id3_data[tag] = val_str
                finding = detect_suspicious(f"ID3 > {tag}", val_str)
                if finding: result.findings.append(finding)
            result.metadata["ID3 Tags"] = id3_data
        except ID3NoHeaderError:
            pass

        try:
            audio = MP3(filepath)
            result.metadata["Audio Info"] = {
                "Duration": f"{audio.info.length:.2f}s",
                "Bitrate": f"{audio.info.bitrate // 1000}kbps",
                "Sample Rate": f"{audio.info.sample_rate}Hz",
                "Channels": audio.info.channels,
            }
        except Exception as ae:
            result.metadata["Audio Info Error"] = {"Message": str(ae)}

    except Exception as e:
        result.metadata["Error"] = {"Message": str(e)}


EXTRACTORS = {
    ".jpg": extract_jpg,
    ".jpeg": extract_jpg,
    ".png": extract_png,
    ".pdf": extract_pdf,
    ".docx": extract_docx,
    ".mp3": extract_mp3,
}

def extract_all(filepath: str, deep: bool = False) -> ExtractionResult:
    """Main entry point for extraction."""
    file_info = get_file_info(filepath)
    result = ExtractionResult(file_info=file_info, deep_scan=deep)
    
    ext = Path(filepath).suffix.lower()
    extractor_func = EXTRACTORS.get(ext)
    
    if not extractor_func:
        result.metadata["Error"] = {"Message": f"Unsupported file type: {ext}"}
        return result
        
    extractor_func(filepath, deep, result)
    return result
