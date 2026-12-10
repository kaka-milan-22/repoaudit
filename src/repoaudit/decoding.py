"""Classify the immediate syntactic consumer of a JavaScript decoder."""

from .language_ir import parser, txt


def destination(ext: str, text: str, offset: int) -> str:
    if ext not in {".js", ".ts", ".tsx", ".jsx"} or len(text) > 256_000:
        return "UNKNOWN"
    data = text.encode()
    tree = parser(".js" if ext == ".jsx" else ext).parse(data)
    pos = len(text[:offset].encode())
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
