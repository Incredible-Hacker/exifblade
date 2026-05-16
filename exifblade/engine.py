"""Core engine for ExifBlade operations."""

import os
from pathlib import Path
from typing import Optional, List

from .models import (
    ExtractionResult,
    InjectionResult,
    WipeResult,
    GenerationResult,
)
from .core import extractor, injector, wiper, generator


class ExifEngine:
    """Orchestrator for ExifBlade operations."""

    def extract(self, file_path: str, deep: bool = False) -> ExtractionResult:
        """Extract metadata from a file."""
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"File not found: {file_path}")
        return extractor.extract_all(file_path, deep=deep)

    def inject(self, file_path: str, payload: str, field: str = "Comment", out: Optional[str] = None) -> InjectionResult:
        """Inject metadata into a file."""
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"File not found: {file_path}")
        return injector.inject_metadata(file_path, payload, field, out)

    def wipe(self, file_path: str, out: Optional[str] = None) -> WipeResult:
        """Strip all metadata from a file."""
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"File not found: {file_path}")
        return wiper.strip_metadata(file_path, out)

    def generate(self, file_type: str, payload_type: str, out: Optional[str] = None, custom_payload: Optional[str] = None) -> GenerationResult:
        """Generate a weaponized file."""
        return generator.generate_file(file_type, payload_type, out, custom_payload)
