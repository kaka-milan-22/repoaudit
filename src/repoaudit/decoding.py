"""Classify the immediate syntactic consumer of a JavaScript decoder."""

from tree_sitter import Tree

from .language_ir import parser, txt


def destinations(ext: str, text: str, offsets: list[int]) -> dict[int, str]:
    """Resolve ordered Unicode offsets with one parse and one UTF-8 cursor."""
    if (
        not offsets
        or ext not in {".js", ".ts", ".tsx", ".jsx", ".cjs", ".mjs"}
        or len(text) > 256_000
    ):
        return {}
    tree = parser(ext).parse(text.encode())
    cursor = pos = 0
    result = {}
    for offset in offsets:
        pos += len(text[cursor:offset].encode())
        cursor = offset
        result[offset] = _consumer(tree, pos)
    return result


def destination(ext: str, text: str, offset: int) -> str:
    return destinations(ext, text, [offset]).get(offset, "UNKNOWN")


def _consumer(tree: Tree, pos: int) -> str:
    node = tree.root_node.descendant_for_byte_range(pos, pos + 1)
    if (
        node is None
        or txt(node) != "atob"
        or node.parent is None
        or node.parent.type != "call_expression"
    ):
        return "UNKNOWN"
    classification = "UNKNOWN"
    current = node.parent.parent
    while current and current.type in {
        "arguments",
        "member_expression",
        "parenthesized_expression",
        "call_expression",
        "new_expression",
    }:
        if current.type in {"call_expression", "new_expression"}:
            fn = txt(
                current.child_by_field_name("function")
                or current.child_by_field_name("constructor")
            )
            if fn in {
                "Function",
                "eval",
                "child_process.exec",
                "child_process.execSync",
            }:
                return "OBFUSCATED_EXECUTABLE_PAYLOAD"
            if fn.endswith(".decodeAudioData"):
                classification = "AUDIO_DECODING"
            elif fn == "JSON.parse":
                classification = "SERIALIZATION"
            elif fn.endswith((".subtle.decrypt", ".subtle.encrypt")):
                classification = "CRYPTOGRAPHIC_TRANSFORMATION"
            elif fn in {"Uint8Array.from", "Buffer.from"}:
                classification = "DATA_DECODING"
            else:
                return "UNKNOWN"
        current = current.parent
    return classification
