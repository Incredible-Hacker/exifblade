"""
ExifBlade - Wiper Module
Strips all metadata from files for anonymization
"""

import os
from pathlib import Path
from typing import Optional

from ..models import WipeResult


def wipe_jpg(filepath: str, out: str) -> bool:
    from PIL import Image
    img = Image.open(filepath)
    # Removing EXIF by creating a new image with just pixel data
    data = list(img.getdata())
    clean = Image.new(img.mode, img.size)
    clean.putdata(data)
    clean.save(out)
    return True


def wipe_pdf(filepath: str, out: str) -> bool:
    import PyPDF2
    reader = PyPDF2.PdfReader(filepath)
    writer = PyPDF2.PdfWriter()
    for page in reader.pages:
        writer.add_page(page)
    # Standard PdfWriter doesn't copy metadata unless instructed
    with open(out, "wb") as f:
        writer.write(f)
    return True


def wipe_docx(filepath: str, out: str) -> bool:
    from docx import Document
    doc = Document(filepath)
    props = doc.core_properties
    # Clear all properties
    props.author = ""
    props.last_modified_by = ""
    props.title = ""
    props.subject = ""
    props.description = ""
    props.keywords = ""
    props.category = ""
    props.comments = ""
    props.version = ""
    props.identifier = ""
    doc.save(out)
    return True


WIPERS = {
    ".jpg": wipe_jpg,
    ".jpeg": wipe_jpg,
    ".png": wipe_jpg,
    ".pdf": wipe_pdf,
    ".docx": wipe_docx,
}


def strip_metadata(file_path: str, out: Optional[str] = None) -> WipeResult:
    """Main entry point for wiping metadata."""
    ext = Path(file_path).suffix.lower()
    wiper_func = WIPERS.get(ext)
    
    if not wiper_func:
        return WipeResult(False, file_path, 0, 0, f"Unsupported file type: {ext}")
        
    target_out = out or file_path
    original_size = os.path.getsize(file_path)
    
    try:
        success = wiper_func(file_path, target_out)
        if success:
            return WipeResult(True, target_out, original_size, os.path.getsize(target_out))
        else:
            return WipeResult(False, file_path, original_size, original_size, "Unknown error during wiping.")
    except Exception as e:
        return WipeResult(False, file_path, original_size, original_size, str(e))
