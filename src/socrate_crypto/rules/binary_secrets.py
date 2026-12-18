"""Binary key-container, ASN.1 DER/BER/PKCS#12 SafeBag, BIP-39, and encoded-secret inspection.

Extracted from `tls_pki_auditor.py` (Roadmap Direction 4) to isolate low-level structural
secret decoders, entropy checks, and content sniffers into a focused, independently testable module.
"""

from __future__ import annotations

import base64
import math
import re
import zlib
from typing import Dict, List, Optional, Tuple

from .._bip39_english import BIP39_INDEX, bip39_checksum_valid

_MAX_BINARY_INSPECT_BYTES = 4096

# PKCS#12 / BER structural inspection constants
_PKCS7_DATA_OID = b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01"
_PKCS7_ENCRYPTED_DATA_OID = b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x06"
_PKCS7_ENVELOPED_DATA_OID = b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x03"
_PKCS12_BAG_OID_PREFIX = b"\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x0a\x01"
_PKCS12_BAG_NAMES = {
    1: "keyBag",
    2: "pkcs8ShroudedKeyBag",
    3: "certBag",
    4: "crlBag",
    5: "secretBag",
    6: "safeContentsBag",
}
_MAX_PKCS12_PARSE_BYTES = 1024 * 1024
_MAX_DER_JUNK_PREFIX = 16
_MAX_DER_TRAILING_SLACK = 64

_HEX_DER_RE = re.compile(r"(?<![0-9A-Fa-f])(30[0-9A-Fa-f]{70,})(?![0-9A-Fa-f])")
_BASE32_RE = re.compile(r"(?<![A-Za-z2-7])([A-Z2-7]{56,}={0,6})(?![A-Za-z2-7=])")
_PUTTY_HEADER_RE = re.compile(r"^PuTTY-User-Key-File-[1-3]:\s*\S+", re.MULTILINE)
_PUTTY_PRIVATE_RE = re.compile(r"^Private-Lines:\s*\d+", re.MULTILINE)
_JWK_PRIVATE_MEMBER_RE = re.compile(r'"(d|k|p|q|dp|dq|qi)"\s*:\s*"([A-Za-z0-9_-]{16,})"')
_JWK_KTY_RE = re.compile(r'"kty"\s*:\s*"(EC|OKP|RSA|oct|AKP)"')
_MNEMONIC_FIELD_RE = re.compile(
    r"(?:mnemonic|seed[_ -]?(?:phrase|words)|recovery[_ -]?(?:phrase|words|seed)|secret[_ -]?(?:phrase|recovery)|bip[-_ ]?39|wallet[_ -]?(?:seed|mnemonic|words|phrase|data|backup)|\bseed\b)",
    re.IGNORECASE,
)
_NONSECRET_SEED_CTX_RE = re.compile(
    r"(?:random|rng|prng|np|numpy|torch|tf|jax|test|shuffle|faker|hypothesis|fuzz|hash|salt)[_ -]?seed|seed[_ -]?(?:value|num|number|int)",
    re.IGNORECASE,
)


def _shannon_entropy(s: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not s:
        return 0.0
    n = len(s)
    counts: Dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((cnt / n) * math.log2(cnt / n) for cnt in counts.values())


def _asn1_seq_inner_offset(data: bytes) -> Optional[int]:
    """Return byte offset of inner DER/BER content inside an ASN.1 SEQUENCE (0x30)."""
    if len(data) < 4 or data[0] != 0x30:
        return None
    length_byte = data[1]
    if length_byte < 0x80:
        return 2
    if length_byte == 0x80:
        return 2  # BER indefinite length (used by some PKCS#12 containers)
    num_len_bytes = length_byte & 0x7F
    if num_len_bytes > 4 or len(data) < 2 + num_len_bytes:
        return None
    return 2 + num_len_bytes


def _asn1_read_tlv_header(data: bytes, pos: int) -> Optional[Tuple[int, int, Optional[int]]]:
    """Parse ASN.1 DER/BER tag + length at `pos`. Returns `(tag, val_start, val_len_or_none)`."""
    if pos + 2 > len(data):
        return None
    tag = data[pos]
    lb = data[pos + 1]
    if lb < 0x80:
        return tag, pos + 2, lb
    if lb == 0x80:
        return tag, pos + 2, None  # BER indefinite length
    nlen = lb & 0x7F
    if nlen > 4 or pos + 2 + nlen > len(data):
        return None
    vlen = int.from_bytes(data[pos + 2 : pos + 2 + nlen], "big")
    return tag, pos + 2 + nlen, vlen


def _detect_binary_key_container(head: bytes, ext: str = "") -> Optional[str]:
    """Structurally inspect binary header bytes (extension-agnostic) for private-key containers.

    Detects JKS/JCEKS, KeePass KDBX, PKCS#8 PrivateKeyInfo (ANY algorithm OID incl. RSA/RSA-PSS/
    ECDSA/Ed25519/Ed448/X25519/X448/ML-DSA/ML-KEM/SLH-DSA), PKCS#8 EncryptedPrivateKeyInfo (PBES2/PBE),
    SEC1 ECPrivateKey, PKCS#1 RSAPrivateKey, and PKCS#12 PFX, while excluding public X.509 certs & SPKI.
    """
    if not head:
        return None
    if head.startswith(b"\xfe\xed\xfe\xed") or head.startswith(b"\xce\xce\xce\xce"):
        return "Java KeyStore (JKS/JCEKS)"
    if head.startswith(b"\x03\xd9\xa2\x9a"):
        return "KeePass KDBX database"

    outer = _asn1_read_tlv_header(head, 0)
    if outer is None or outer[0] != 0x30:
        return None
    inner_pos = outer[1]
    c1 = _asn1_read_tlv_header(head, inner_pos)
    if c1 is None:
        return None
    c1_tag, c1_val_start, c1_len = c1

    # 1. PKCS#12 PFX: SEQUENCE { INTEGER(3), SEQUENCE { OID(1.2.840.113549.1.7.1) ... } }
    if c1_tag == 0x02 and c1_len == 1 and c1_val_start + 1 <= len(head) and head[c1_val_start] == 0x03:
        if b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01" in head[:96]:
            return "ASN.1 PKCS#12 (PFX) container"
    if ext in (".p12", ".pfx") and b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01" in head[:96]:
        return "ASN.1 PKCS#12 (PFX) container"

    # 2. PKCS#8 EncryptedPrivateKeyInfo: SEQUENCE { SEQUENCE { OID(PBES2 / PKCS#5 / PKCS#12 PBE) ... }, OCTET STRING }
    if c1_tag == 0x30 and c1_len is not None:
        alg_slice = head[c1_val_start : c1_val_start + min(c1_len, 96)]
        pbe_prefixes = (
            b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x05\x0d",  # PBES2 (1.2.840.113549.1.5.13)
            b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x05",      # PKCS#5 pbeWith* (1.2.840.113549.1.5.*)
            b"\x06\x0a\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x01",  # PKCS#12 PBE (1.2.840.113549.1.12.1.*)
        )
        if any(p in alg_slice for p in pbe_prefixes):
            c2_pos = c1_val_start + c1_len
            c2 = _asn1_read_tlv_header(head, c2_pos)
            if c2 is not None and c2[0] == 0x04 and (c2[2] is None or c2[2] >= 16):
                return "ASN.1 PKCS#8 EncryptedPrivateKeyInfo"

    # 3. Structural PKCS#8 PrivateKeyInfo (v0 or v1): SEQUENCE { INTEGER(0|1), SEQUENCE { OID ... }, OCTET STRING (>=16B) }
    #    Note: Public X.509 Certificates & SubjectPublicKeyInfo start with SEQUENCE (0x30), NOT INTEGER (0x02).
    if c1_tag == 0x02 and c1_len == 1 and c1_val_start + 1 <= len(head) and head[c1_val_start] in (0x00, 0x01):
        ver = head[c1_val_start]
        c2_pos = c1_val_start + 1
        c2 = _asn1_read_tlv_header(head, c2_pos)
        if c2 is not None:
            c2_tag, c2_val_start, c2_len = c2
            # 3a. PKCS#8 PrivateKeyInfo: child 2 is AlgorithmIdentifier SEQUENCE starting with OID (0x06), child 3 is OCTET STRING (0x04)
            if c2_tag == 0x30 and c2_len is not None and c2_len >= 5 and c2_val_start < len(head) and head[c2_val_start] == 0x06:
                c3_pos = c2_val_start + c2_len
                c3 = _asn1_read_tlv_header(head, c3_pos)
                if c3 is not None and c3[0] == 0x04 and (c3[2] is None or c3[2] >= 16):
                    return "ASN.1 PKCS#8 PrivateKeyInfo"
                # Truncated base64 prefix check (e.g. first 36-48 bytes of a PKCS#8 header where c3 starts past decoded prefix)
                if c3_pos >= len(head) and len(head) >= 24:
                    alg_slice = head[c2_val_start : min(len(head), c2_val_start + c2_len)]
                    known_key_oids = (
                        b"\x2a\x86\x48\xce\x3d\x02\x01",          # id-ecPublicKey
                        b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01",  # rsaEncryption
                        b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0a",  # id-RSASSA-PSS
                        b"\x2b\x65\x6e",                          # X25519
                        b"\x2b\x65\x6f",                          # X448
                        b"\x2b\x65\x70",                          # Ed25519
                        b"\x2b\x65\x71",                          # Ed448
                        b"\x2a\x86\x48\xce\x38\x04\x01",          # id-dsa
                        b"\x60\x86\x48\x01\x65\x03\x04\x03",      # NIST ML-DSA / SLH-DSA
                        b"\x60\x86\x48\x01\x65\x03\x04\x04",      # NIST ML-KEM
                    )
                    if any(oid in alg_slice for oid in known_key_oids):
                        return "ASN.1 PKCS#8 PrivateKeyInfo"
            # 3b. SEC1 ECPrivateKey: SEQUENCE { INTEGER(1), OCTET STRING (16..96B), ... }
            if ver == 0x01 and c2_tag == 0x04 and c2_len is not None and 16 <= c2_len <= 96:
                return "ASN.1 SEC1 ECPrivateKey"
            # 3c. PKCS#1 RSAPrivateKey: SEQUENCE { INTEGER(0), INTEGER(modulus >= 64B), ... }
            if ver == 0x00 and c2_tag == 0x02 and c2_len is not None and c2_len >= 64:
                return "ASN.1 PKCS#1 RSAPrivateKey"
    return None


def _ber_tlv(data: bytes, pos: int, end: int, depth: int = 0) -> Optional[Tuple[int, int, int, int]]:
    """Parse one BER/DER TLV in ``data[pos:end]``.

    Returns ``(tag, content_start, content_end, next_pos)``. Indefinite lengths (BER, used by some
    PKCS#12 producers) are resolved by walking the children up to the end-of-contents octets.
    """
    if depth > 32 or pos + 2 > end:
        return None
    tag = data[pos]
    if tag & 0x1F == 0x1F:
        return None  # high-tag-number form is never used by the structures inspected here
    lb = data[pos + 1]
    hdr = pos + 2
    if lb == 0x80:
        if not tag & 0x20:
            return None
        cur = hdr
        while True:
            if cur + 2 > end:
                return None
            if data[cur] == 0 and data[cur + 1] == 0:
                return tag, hdr, cur, cur + 2
            child = _ber_tlv(data, cur, end, depth + 1)
            if child is None:
                return None
            cur = child[3]
    if lb < 0x80:
        clen = lb
    else:
        nlen = lb & 0x7F
        if nlen > 4 or hdr + nlen > end:
            return None
        clen = int.from_bytes(data[hdr : hdr + nlen], "big")
        hdr += nlen
    if hdr + clen > end:
        return None
    return tag, hdr, hdr + clen, hdr + clen


def _ber_children(data: bytes, start: int, end: int) -> Optional[List[Tuple[int, int, int]]]:
    out: List[Tuple[int, int, int]] = []
    pos = start
    while pos < end:
        if pos + 2 <= end and data[pos] == 0 and data[pos + 1] == 0:
            break  # end-of-contents of an enclosing indefinite-length value
        tlv = _ber_tlv(data, pos, end)
        if tlv is None:
            return None
        out.append((tlv[0], tlv[1], tlv[2]))
        pos = tlv[3]
        if len(out) > 4096:
            return None
    return out


def _ber_octets(data: bytes, tag: int, start: int, end: int, depth: int = 0) -> Optional[bytes]:
    """Return the value of an OCTET STRING (primitive 0x04 or BER-constructed 0x24)."""
    if tag == 0x04:
        return data[start:end]
    if tag == 0x24 and depth < 8:
        kids = _ber_children(data, start, end)
        if kids is None:
            return None
        parts = []
        for ktag, ks, ke in kids:
            part = _ber_octets(data, ktag, ks, ke, depth + 1)
            if part is None:
                return None
            parts.append(part)
        return b"".join(parts)
    return None


def _pkcs12_scan_safe_contents(buf: bytes, summary: Dict[str, int], depth: int = 0) -> bool:
    """Count SafeBag types in a SafeContents (SEQUENCE OF SafeBag). Returns False if unparseable."""
    outer = _ber_tlv(buf, 0, len(buf))
    if outer is None or outer[0] != 0x30 or depth > 4:
        return False
    bags = _ber_children(buf, outer[1], outer[2])
    if bags is None:
        return False
    for btag, bs, be in bags:
        if btag != 0x30:
            return False
        fields = _ber_children(buf, bs, be)
        if not fields or fields[0][0] != 0x06:
            return False
        oid = buf[fields[0][1] : fields[0][2]]
        if len(oid) == len(_PKCS12_BAG_OID_PREFIX) + 1 and oid.startswith(_PKCS12_BAG_OID_PREFIX):
            name = _PKCS12_BAG_NAMES.get(oid[-1], "unknownBag")
        else:
            name = "unknownBag"
        summary[name] = summary.get(name, 0) + 1
        if name == "safeContentsBag" and len(fields) >= 2 and fields[1][0] == 0xA0:
            nested = buf[fields[1][1] : fields[1][2]]
            if not _pkcs12_scan_safe_contents(nested, summary, depth + 1):
                return False
    return True


def _pkcs12_bag_summary(data: bytes) -> Optional[Dict[str, int]]:
    """Walk a PKCS#12 PFX (RFC 7292) and count SafeBag types without any password.

    ``encryptedData``/``envelopedData`` ContentInfos are counted as ``opaqueContentInfo``: their bag
    types cannot be seen without the password. Returns None if the structure cannot be parsed.
    """
    outer = _ber_tlv(data, 0, len(data))
    if outer is None or outer[0] != 0x30:
        return None
    pfx = _ber_children(data, outer[1], outer[2])
    if not pfx or len(pfx) < 2 or pfx[0][0] != 0x02 or pfx[1][0] != 0x30:
        return None
    ci = _ber_children(data, pfx[1][1], pfx[1][2])
    if not ci or len(ci) < 2 or ci[0][0] != 0x06 or data[ci[0][1] : ci[0][2]] != _PKCS7_DATA_OID or ci[1][0] != 0xA0:
        return None  # signedData-protected PFX (public-key integrity mode) is reported as unparsed
    explicit = _ber_children(data, ci[1][1], ci[1][2])
    if not explicit:
        return None
    auth_safe = _ber_octets(data, explicit[0][0], explicit[0][1], explicit[0][2])
    if auth_safe is None:
        return None
    seq = _ber_tlv(auth_safe, 0, len(auth_safe))
    if seq is None or seq[0] != 0x30:
        return None
    infos = _ber_children(auth_safe, seq[1], seq[2])
    if infos is None:
        return None
    summary: Dict[str, int] = {}
    for itag, ist, ien in infos:
        if itag != 0x30:
            return None
        parts = _ber_children(auth_safe, ist, ien)
        if not parts or parts[0][0] != 0x06:
            return None
        oid = auth_safe[parts[0][1] : parts[0][2]]
        if oid == _PKCS7_DATA_OID:
            if len(parts) < 2 or parts[1][0] != 0xA0:
                return None
            inner = _ber_children(auth_safe, parts[1][1], parts[1][2])
            if not inner:
                return None
            safe_contents = _ber_octets(auth_safe, inner[0][0], inner[0][1], inner[0][2])
            if safe_contents is None or not _pkcs12_scan_safe_contents(safe_contents, summary):
                return None
        elif oid in (_PKCS7_ENCRYPTED_DATA_OID, _PKCS7_ENVELOPED_DATA_OID):
            summary["opaqueContentInfo"] = summary.get("opaqueContentInfo", 0) + 1
        else:
            summary["unknownContentInfo"] = summary.get("unknownContentInfo", 0) + 1
    return summary


def _find_der_key_container(data: bytes, ext: str = "", total_len: Optional[int] = None) -> Optional[Tuple[str, int]]:
    """Structural private-key container check at offset 0, then at up to 16 leading junk bytes.

    A match at a non-zero offset additionally requires the outer DER length to end within
    64 bytes of the end of the file, so random 0x30 bytes inside other binaries do not match.
    Returns ``(kind, offset)``.
    """
    kind = _detect_binary_key_container(data[:_MAX_BINARY_INSPECT_BYTES], ext)
    if kind is not None:
        return kind, 0
    limit = min(_MAX_DER_JUNK_PREFIX, len(data) - 4)
    flen = total_len if total_len is not None else len(data)
    for off in range(1, max(1, limit + 1)):
        if data[off] != 0x30:
            continue
        hdr = _asn1_read_tlv_header(data, off)
        if hdr is None or hdr[2] is None:
            continue
        der_end = hdr[1] + hdr[2]
        if der_end > flen or flen - der_end > _MAX_DER_TRAILING_SLACK:
            continue
        kind = _detect_binary_key_container(data[off : off + _MAX_BINARY_INSPECT_BYTES], ext)
        if kind is not None:
            return kind, off
    return None


def _sniff_text(data: bytes) -> Tuple[Optional[str], str]:
    """Decode ``data`` as text by content (BOM, BOM-less UTF-16 heuristic, UTF-8); None if binary."""
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        enc = "utf-16-le" if data[0] == 0xFF else "utf-16-be"
        body = data[2:]
        return body[: len(body) - (len(body) % 2)].decode(enc, errors="ignore"), enc
    sample = data[:_MAX_BINARY_INSPECT_BYTES]
    if len(sample) >= 16 and b"\x00" in sample:
        half = len(sample) // 2
        even_zero = sample[0::2].count(0)
        odd_zero = sample[1::2].count(0)
        if odd_zero >= 0.6 * half and even_zero <= 0.05 * half:
            return data[: len(data) - (len(data) % 2)].decode("utf-16-le", errors="ignore"), "utf-16-le"
        if even_zero >= 0.6 * half and odd_zero <= 0.05 * half:
            return data[: len(data) - (len(data) % 2)].decode("utf-16-be", errors="ignore"), "utf-16-be"
    if b"\x00" in sample:
        return None, "binary"
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    return data.decode("utf-8", errors="ignore"), "utf-8"


def _gunzip_bounded(data: bytes, limit: int) -> Optional[bytes]:
    """Decompress a gzip stream, returning at most ``limit`` bytes (zip-bomb safe)."""
    try:
        dec = zlib.decompressobj(wbits=31)
        out = dec.decompress(data, limit)
    except zlib.error:
        return None
    return out or None


def _decode_hex_der_private_key(hex_blob: str) -> Optional[str]:
    """Decode a hex string and check it structurally for a DER private-key container."""
    sample = hex_blob[: 2 * _MAX_BINARY_INSPECT_BYTES]
    if len(sample) % 2:
        sample = sample[:-1]
    try:
        raw = bytes.fromhex(sample)
    except ValueError:
        return None
    return _detect_binary_key_container(raw, ".der")


def _decode_base32_private_key(b32_blob: str) -> Optional[str]:
    """Decode an RFC 4648 Base32 token and check it for a PEM or DER private-key container."""
    clean = b32_blob.rstrip("=")
    clean = clean[: (min(len(clean), 1024) // 8) * 8]
    if len(clean) < 56:
        return None
    try:
        raw = base64.b32decode(clean)
    except (ValueError, base64.binascii.Error):
        return None
    if b"-----BEGIN " in raw:
        return "Base32-encoded PEM private key" if b"PRIVATE KEY" in raw else None
    kind = _detect_binary_key_container(raw, ".der")
    return f"Base32-encoded {kind}" if kind else None


def _bip39_verdict(words: List[str], has_field_ctx: bool) -> Optional[str]:
    """Decide whether a 12-24 word run is a BIP-39 mnemonic.

    - Without a secret-named field: every word must be in the official 2048-word list AND the
      BIP-39 checksum must be valid (false-positive rate for random wordlist-only runs: 2^-(n/3)).
    - In a mnemonic/seed-phrase-named field: at most one word may be outside the list and the
      checksum is reported but not required (one wrong word is brute-forced in 2048*n tries).
    """
    if len(words) not in (12, 15, 18, 21, 24):
        return None
    in_list = sum(1 for w in words if w in BIP39_INDEX)
    checksum_ok = in_list == len(words) and bip39_checksum_valid(words)
    if checksum_ok:
        return "valid BIP-39 checksum"
    if has_field_ctx and in_list >= len(words) - 1:
        return f"{in_list}/{len(words)} official BIP-39 words in a seed-phrase field, checksum invalid"
    return None


def _mask_secret_token(token: str) -> str:
    """Fully mask a secret: no leading or trailing characters are kept, only its length."""
    return f"[REDACTED:{len(token)} chars]"


def _decode_headerless_b64_private_key(b64_blob: str, _depth: int = 0) -> Optional[str]:
    """Verify if a headerless standard/URL-safe Base64 blob decodes to a PEM or ASN.1 private-key container."""
    clean = re.sub(r"\s+", "", b64_blob).replace("-", "+").replace("_", "/")
    if len(clean) < 36:
        return None
    sample = clean[:256]
    pad = (-len(sample)) % 4
    try:
        decoded = base64.b64decode(sample + ("=" * pad), validate=False)
    except Exception:
        return None
    if len(decoded) < 16:
        return None
    if b"-----BEGIN " in decoded:
        if b"PRIVATE KEY" in decoded:
            return "Headerless Base64-encoded PEM private key"
        return None
    kind = _detect_binary_key_container(decoded, ".der")
    if kind is None and _depth == 0 and re.fullmatch(rb"[A-Za-z0-9+/_=-]{36,}", decoded[:192]):
        # Double Base64 (an encoded blob encoded again): decode one more layer from the full token.
        try:
            inner = base64.b64decode(clean + ("=" * ((-len(clean)) % 4)), validate=False)[:384]
        except Exception:
            return None
        inner_kind = _decode_headerless_b64_private_key(inner.decode("ascii", errors="ignore"), _depth=1)
        return f"double-Base64 {inner_kind}" if inner_kind else None
    return kind
