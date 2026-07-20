from cryptography.hazmat.primitives.ciphers.aead import AESGCM
def parse(path):
    cases=[]; cur={}
    for line in open(path):
        line=line.strip()
        if line=="---": cases.append(cur); cur={}; continue
        k,v=line.split("=",1); cur[k]=v
    return cases
cases=parse("cases.txt")
fails=0
for i,c in enumerate(cases):
    key=bytes.fromhex(c["KEY"]); iv=bytes.fromhex(c["IV"]); aad=bytes.fromhex(c["AAD"]); pt=bytes.fromhex(c["PT"])
    ct_tag = AESGCM(key).encrypt(iv, pt, aad if aad else None)
    ct, tag = ct_tag[:-16], ct_tag[-16:]
    ok = ct.hex()==c["CT"] and tag.hex()==c["TAG"]
    print(f"case {i:2d}: {'PASS' if ok else 'FAIL'}")
    if not ok: fails+=1
print("TOTAL", len(cases), "FAILURES", fails)
