"""Shannon entropy calculation for byte sequences and files."""
import math
from collections import Counter
from pathlib import Path
from typing import Union


def calculate_entropy(data: bytes) -> float:
    """
    Calculate the Shannon entropy of a byte string.
    Returns a value in the range [0.0, 8.0].
    - 0.0: Completely predictable (e.g. empty or single repeated byte).
    - ~3.0 - 5.0: Typical human language or plain text.
    - ~7.0 - 8.0: Highly compressed or encrypted random data.
    """
    if not data:
        return 0.0

    length = len(data)
    counts = Counter(data)
    entropy = 0.0

    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)

    return round(entropy, 4)


def calculate_file_entropy(file_path: Union[str, Path], sample_size: int = 65536) -> float:
    """
    Calculate the Shannon entropy of a file by sampling the first sample_size bytes (default 64 KB).
    Sampling keeps analysis fast on large files while detecting encryption headers and payloads.
    Returns 0.0 if the file cannot be read or is empty.
    """
    path = Path(file_path)
    if not path.is_file():
        return 0.0

    try:
        with open(path, "rb") as f:
            chunk = f.read(sample_size)
            return calculate_entropy(chunk)
    except (OSError, PermissionError):
        return 0.0
