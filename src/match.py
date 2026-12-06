import re
def vkey(v): return [(0, int(t)) if t.isdigit() else (-1, t.lower()) for t in re.findall(r"\d+|[a-zA-Z]+", v)]
def cmpv(a, b): x, y = vkey(a), vkey(b); return (x > y) - (x < y)

def applies(m, vendor, product, version):
    if not m.get("vulnerable"): return False
    p = m["criteria"].split(":")           # cpe:2.3:a:vendor:product:version:...
    if p[3] != vendor or p[4] != product: return False
    si, se = m.get("versionStartIncluding"), m.get("versionStartExcluding")
    ei, ee = m.get("versionEndIncluding"), m.get("versionEndExcluding")
    has_range = any((si, se, ei, ee))
    if p[5] == "-": return False
    if p[5] == "*":
        if not has_range: return True
        return not ((si and cmpv(version, si) < 0) or (se and cmpv(version, se) <= 0)
                    or (ei and cmpv(version, ei) > 0) or (ee and cmpv(version, ee) >= 0))
    return cmpv(p[5], version) == 0

def cve_affects(cve, vendor, product, version):
    return any(applies(m, vendor, product, version) for m in cve["cpe_matches"])


# python -c "from src.match import cmpv; print(cmpv('1.1.1k','1.1.1l')); print(cmpv('2.4.49','2.4.5'))"
# -1
# 1