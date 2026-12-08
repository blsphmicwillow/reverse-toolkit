#!/usr/bin/env python3
"""Remove Java comments from CFR output without touching string/char/text literals."""
import sys

def strip(src: str) -> str:
    out = []
    i, n = 0, len(src)
    state = None  # None, 'line', 'block', 'str', 'char', 'text'
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ''
        if state is None:
            if c == '/' and nxt == '/':
                state = 'line'; i += 2; continue
            if c == '/' and nxt == '*':
                state = 'block'; i += 2; continue
            if c == '"':
                if src.startswith('"""', i):
                    state = 'text'; out.append('"""'); i += 3; continue
                state = 'str'
            elif c == "'":
                state = 'char'
            out.append(c); i += 1; continue
        if state == 'line':
            if c in '\r\n':
                state = None; out.append(c)
            i += 1; continue
        if state == 'block':
            if c == '*' and nxt == '/':
                state = None; i += 2; continue
            if c in '\r\n':
                out.append(c)
            i += 1; continue
        if state in ('str', 'char'):
            out.append(c)
            if c == '\\' and i + 1 < n:
                out.append(src[i + 1]); i += 2; continue
            if (state == 'str' and c == '"') or (state == 'char' and c == "'"):
                state = None
            i += 1; continue
        if state == 'text':
            if src.startswith('"""', i):
                out.append('"""'); state = None; i += 3; continue
            out.append(c); i += 1; continue

    lines = [ln.rstrip() for ln in ''.join(out).split('\n')]
    cleaned = []
    blank = 0
    for ln in lines:
        if ln == '':
            blank += 1
            if blank > 1:
                continue
        else:
            blank = 0
        cleaned.append(ln)
    return '\n'.join(cleaned)

if __name__ == '__main__':
    src_path, dst_path = sys.argv[1], sys.argv[2]
    with open(src_path, encoding='utf-8') as f:
        data = f.read()
    with open(dst_path, 'w', encoding='utf-8') as f:
        f.write(strip(data))
    print(f'wrote {dst_path}')
