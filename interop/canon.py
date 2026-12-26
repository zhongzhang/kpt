import sys, xml.etree.ElementTree as ET
def walk(e, d, out):
    if e.tag == 'Item' and e.findtext('Key') == '_LAST_MODIFIED': return  # KeePassXC stamps this itself on export
    a = ' '.join(f'{k}={v!r}' for k, v in sorted(e.attrib.items()))
    t = (e.text or '') if len(e) == 0 else ''
    out.append('  ' * d + f'<{e.tag} {a}> {t!r}')
    kids = list(e)
    if e.tag == 'CustomData':  # KeePassXC iterates a QHash: export order is random per process
        kids.sort(key=lambda c: c.findtext('Key') or '')
    for c in kids: walk(c, d + 1, out)
out = []; walk(ET.parse(sys.argv[1]).getroot(), 0, out); print('\n'.join(out))
