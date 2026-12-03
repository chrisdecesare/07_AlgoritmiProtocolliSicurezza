"""Codifica canonica di tutto ciò che viene firmato o messo in un hash.

Ogni campo è preceduto dalla sua lunghezza e ogni messaggio da un'etichetta:
due messaggi diversi non possono produrre gli stessi byte, e la firma di un
tipo di messaggio non vale per un altro.
"""
from __future__ import annotations

import hashlib

PREFISSO = b"voto-v2"


def _campo(valore) -> bytes:
    if isinstance(valore, bool):
        raise TypeError("i booleani non hanno una codifica canonica")
    if isinstance(valore, bytes):
        tipo, dati = b"b", valore
    elif isinstance(valore, str):
        tipo, dati = b"s", valore.encode("utf-8")
    elif isinstance(valore, int):
        if valore < 0:
            raise ValueError("solo interi non negativi")
        tipo, dati = b"i", valore.to_bytes((valore.bit_length() + 7) // 8 or 1, "big")
    elif isinstance(valore, (list, tuple)):
        tipo, dati = b"l", len(valore).to_bytes(4, "big") + b"".join(map(_campo, valore))
    else:
        raise TypeError(f"tipo non codificabile: {type(valore).__name__}")
    return tipo + len(dati).to_bytes(4, "big") + dati


def encode(etichetta: str, *campi) -> bytes:
    return PREFISSO + _campo(etichetta) + b"".join(map(_campo, campi))


def digest(etichetta: str, *campi) -> bytes:
    return hashlib.sha256(encode(etichetta, *campi)).digest()
