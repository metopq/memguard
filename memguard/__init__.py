"""memguard: Zero-dependency agent memory poisoning, conflict, decay, and PII firewall."""
from memguard.core import (
    ProvenanceChain,
    compute_decay_score,
    scan_memory_records,
    scan_memory_file,
    to_markdown,
    to_sarif,
)

__version__ = "1.0.0"
__all__ = [
    "ProvenanceChain",
    "compute_decay_score",
    "scan_memory_records",
    "scan_memory_file",
    "to_markdown",
    "to_sarif",
]
