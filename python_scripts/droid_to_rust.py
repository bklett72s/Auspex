import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Final, TypedDict

# namespace definition
NS: Final[dict[str, str]] = {"pronom": "http://www.nationalarchives.gov.uk/pronom/SignatureFile"}


class SignatureData(TypedDict):
    """A byte sequence and the range of positions at which it may start."""

    Signature: str
    MinOffset: int
    MaxOffset: int


class FormatSignature(SignatureData):
    """A signature together with the file format it identifies."""

    Name: str
    Extensions: list[str]


def extract_magic_bit_data(xml_bytes: bytes) -> list[FormatSignature]:
    """Return one dict per (file format, signature) pair in the DROID signature file.

    Only the first byte sequence of each signature is used, and only when it is
    anchored to the beginning of the file. The offsets give the range of
    positions at which that sequence may start.
    """
    root = ET.fromstring(xml_bytes)

    signatures: dict[str, SignatureData] = {}
    for sig in root.findall(".//pronom:InternalSignature", NS):
        byte_seq = sig.find("pronom:ByteSequence", NS)
        if byte_seq is None or byte_seq.get("Reference") != "BOFoffset":
            continue

        sub_seq = byte_seq.find("pronom:SubSequence", NS)
        if sub_seq is None:
            continue
        sequence = sub_seq.find("pronom:Sequence", NS)
        if sequence is None or not sequence.text:
            continue

        min_offset = int(sub_seq.get("SubSeqMinOffset") or 0)
        signatures[sig.attrib["ID"]] = {
            "Signature": sequence.text,
            "MinOffset": min_offset,
            "MaxOffset": int(sub_seq.get("SubSeqMaxOffset") or min_offset),
        }

    matched_data: list[FormatSignature] = []
    for fmt in root.findall(".//pronom:FileFormat", NS):
        extensions = [e.text.lower() for e in fmt.findall("pronom:Extension", NS) if e.text]
        for sig_ref in fmt.findall("pronom:InternalSignatureID", NS):
            data = signatures.get(sig_ref.text or "")
            if data is not None:
                matched_data.append(
                    {
                        "Name": fmt.attrib["Name"],
                        "Extensions": extensions,
                        "Signature": data["Signature"],
                        "MinOffset": data["MinOffset"],
                        "MaxOffset": data["MaxOffset"],
                    }
                )

    matched_data.sort(key=lambda x: x["Name"])
    return matched_data


def rust_string(text: str) -> str:
    """Return `text` as a Rust string literal."""
    escaped = "".join(
        "\\" + c if c in '\\"' else c if c.isprintable() else f"\\u{{{ord(c):x}}}" for c in text
    )
    return f'"{escaped}"'


def rust_table(signatures: list[FormatSignature]) -> str:
    """Return the signatures as a Rust expression of type `&[Signature]`."""
    rows: list[str] = []
    for sig in signatures:
        data = "".join(f"\\x{byte:02x}" for byte in bytes.fromhex(sig["Signature"]))
        extensions = ", ".join(rust_string(e) for e in sig["Extensions"])
        rows.append(
            f'Signature {{ name: {rust_string(sig["Name"])}, bytes: b"{data}", '
            f"extensions: &[{extensions}], min_offset: {sig['MinOffset']}, "
            f"max_offset: {sig['MaxOffset']} }},\n"
        )
    return "&[\n" + "".join(rows) + "]\n"


if __name__ == "__main__":
    xml_path, out_path = sys.argv[1:]
    table = rust_table(extract_magic_bit_data(Path(xml_path).read_bytes()))
    Path(out_path).write_text(table, encoding="utf-8", newline="\n")
