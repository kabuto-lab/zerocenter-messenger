from pathlib import Path
path = Path(__file__).resolve().parents[1] / 'styles.css'
css = path.read_text(encoding='utf-8')
def clean(text):
    result = []
    i = 0
    while i < len(text):
        opening = text.find('{', i)
        if opening == -1:
            result.append(text[i:])
            break
        depth = 1
        end = opening + 1
        while end < len(text) and depth:
            if text[end] == '{': depth += 1
            if text[end] == '}': depth -= 1
            end += 1
        header = text[i:opening]
        body = text[opening + 1:end - 1]
        if header.lstrip().startswith('@'):
            result.append(header + '{' + clean(body) + '}')
        else:
            selectors = [s for s in header.split(',') if '[data-world=vector]' not in s and '[data-world=orbit]' not in s and '.swatch.vector' not in s]
            if selectors:
                result.append(','.join(selectors) + '{' + body + '}')
        i = end
    return ''.join(result)
path.write_text(clean(css),encoding='utf-8')
