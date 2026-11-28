"""Analizador léxico mínimo de PowerShell para validar la estructura de los scripts
generados cuando no hay PowerShell disponible (CI en Linux).

Comprueba: comentarios de bloque cerrados, cadenas cerradas, y que (), {}, [] y
$( ) están balanceados y correctamente anidados. Devuelve una lista de errores.
"""
from __future__ import annotations

PAIRS = {")": "(", "}": "{", "]": "["}


def lex_errors(src: str) -> list[str]:
    errors: list[str] = []
    stack: list[tuple[str, int]] = []
    i, n, line = 0, len(src), 1

    def push(ch):
        stack.append((ch, line))

    def pop(ch):
        if not stack:
            errors.append(f"línea {line}: '{ch}' sin apertura")
            return
        top, ln = stack.pop()
        if top != PAIRS[ch]:
            errors.append(f"línea {line}: '{ch}' cierra '{top}' abierto en línea {ln}")

    def read_dq(i: int) -> int:
        """Cadena entre comillas dobles; admite `escape y $( ... ) anidado."""
        nonlocal line
        start = line
        i += 1
        while i < n:
            c = src[i]
            if c == "\n":
                line += 1
            if c == "`":
                i += 2
                continue
            if c == '"':
                if i + 1 < n and src[i + 1] == '"':
                    i += 2
                    continue
                return i + 1
            if c == "$" and i + 1 < n and src[i + 1] == "(":
                i = read_code(i + 2, until=")")
                continue
            i += 1
        errors.append(f"línea {start}: cadena \" sin cerrar")
        return n

    def read_code(i: int, until: str | None = None) -> int:
        nonlocal line
        base = len(stack)
        if until:
            push("(")
        while i < n:
            c = src[i]
            if c == "\n":
                line += 1
                i += 1
            elif c == "`":
                i += 2
            elif src.startswith("<#", i):
                end = src.find("#>", i + 2)
                if end < 0:
                    errors.append(f"línea {line}: comentario <# sin cerrar")
                    return n
                line += src.count("\n", i, end)
                i = end + 2
            elif c == "#":
                end = src.find("\n", i)
                i = n if end < 0 else end
            elif c == "'":
                j = i + 1
                while True:
                    k = src.find("'", j)
                    if k < 0:
                        errors.append(f"línea {line}: cadena ' sin cerrar")
                        return n
                    if k + 1 < n and src[k + 1] == "'":
                        j = k + 2
                        continue
                    break
                line += src.count("\n", i, k)
                i = k + 1
            elif c == '"':
                i = read_dq(i)
            elif c in "({[":
                push(c)
                i += 1
            elif c in ")}]":
                pop(c)
                i += 1
                if until and c == until and len(stack) == base:
                    return i
            else:
                i += 1
        return i

    read_code(0)
    for ch, ln in stack:
        errors.append(f"línea {ln}: '{ch}' sin cerrar")
    return errors


def try_has_handler(src: str) -> bool:
    """Todo `try {` debe ir seguido de catch o finally."""
    import re
    code = re.sub(r"'(?:[^']|'')*'", "''", src)
    tries = len(re.findall(r"\btry\s*\{", code))
    handlers = len(re.findall(r"\}\s*(catch|finally)\b", code))
    return handlers >= tries


def executable_text(src: str) -> str:
    """Devuelve el código ejecutable: sin comentarios ni literales de comillas simples.
    Las cadenas con comillas dobles se conservan (pueden ejecutar $( ))."""
    out, i, n = [], 0, len(src)
    while i < n:
        if src.startswith("<#", i):
            end = src.find("#>", i + 2)
            i = n if end < 0 else end + 2
        elif src[i] == "#":
            end = src.find("\n", i)
            i = n if end < 0 else end
        elif src[i] == "'":
            j = i + 1
            while True:
                k = src.find("'", j)
                if k < 0:
                    k = n
                    break
                if k + 1 < n and src[k + 1] == "'":
                    j = k + 2
                    continue
                break
            out.append("''")
            i = k + 1
        elif src[i] == "`":
            out.append(src[i:i + 2])
            i += 2
        else:
            out.append(src[i])
            i += 1
    return "".join(out)
