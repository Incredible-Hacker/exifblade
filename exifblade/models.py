"""Data models for ExifBlade results."""

from dataclasses import dataclass, field
from typing import Dict, List, Any, Optional
from datetime import datetime


@dataclass
class MetadataFinding:
    """A suspicious finding in metadata."""
    tag: str
    value: str
    patterns: List[str]
    severity: str = "HIGH"  # LOW, MEDIUM, HIGH, CRITICAL


@dataclass
class FileInfo:
    """General information about a file."""
    filename: str
    format: str
    size_bytes: int
    mime_type: Optional[str] = None
    width: Optional[int] = None
    height: Optional[int] = None


@dataclass
class ExtractionResult:
    """Result of a metadata extraction operation."""
    file_info: FileInfo
    metadata: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    findings: List[MetadataFinding] = field(default_factory=list)
    deep_scan: bool = False

    @property
    def total_findings(self) -> int:
        return len(self.findings)


@dataclass
class InjectionResult:
    """Result of a metadata injection operation."""
    success: bool
    file_path: str
    field: str
    payload: str
    error: Optional[str] = None


@dataclass
class WipeResult:
    """Result of a metadata wiping operation."""
    success: bool
    file_path: str
    original_size: int
    new_size: int
    error: Optional[str] = None


@dataclass
class GenerationResult:
    """Result of a weaponized file generation."""
    success: bool
    file_path: str
    file_type: str
    payload_type: str
    error: Optional[str] = None
