"""Unit tests for Shannon entropy calculation."""
import os
from pathlib import Path
import pytest
from app.core.entropy import calculate_entropy, calculate_file_entropy


def test_entropy_empty_bytes():
    assert calculate_entropy(b"") == 0.0


def test_entropy_single_repeated_byte():
    assert calculate_entropy(b"A" * 1000) == 0.0


def test_entropy_normal_text():
    text = b"The quick brown fox jumps over the lazy dog. A normal document contains predictable prose."
    e = calculate_entropy(text)
    assert 3.5 <= e <= 5.0


def test_entropy_random_bytes():
    random_data = os.urandom(10000)
    e = calculate_entropy(random_data)
    assert 7.9 <= e <= 8.0


def test_calculate_file_entropy_nonexistent(tmp_path: Path):
    non_existent = tmp_path / "does_not_exist.txt"
    assert calculate_file_entropy(non_existent) == 0.0


def test_calculate_file_entropy_empty_file(tmp_path: Path):
    empty_f = tmp_path / "empty.txt"
    empty_f.write_bytes(b"")
    assert calculate_file_entropy(empty_f) == 0.0


def test_calculate_file_entropy_text_vs_random(tmp_path: Path):
    text_f = tmp_path / "normal.txt"
    text_f.write_text("Hello world! This is a test file for Shannon entropy calculations.")
    rand_f = tmp_path / "encrypted.locked"
    rand_f.write_bytes(os.urandom(16384))

    e_text = calculate_file_entropy(text_f)
    e_rand = calculate_file_entropy(rand_f)

    assert 3.0 <= e_text <= 5.5
    assert 7.8 <= e_rand <= 8.0
