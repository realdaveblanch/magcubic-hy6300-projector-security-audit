from androguard.core.dex import DEX
import zipfile, sys
p=sys.argv[1]
terms=[x.lower() for x in sys.argv[2:]]
out=[]
with zipfile.ZipFile(p) as z:
    for n in z.namelist():
        if not n.endswith('.dex'):
            continue
        d=DEX(z.read(n))
        for x in d.get_strings():
            if isinstance(x,bytes):
                x=x.decode('utf8','replace')
            x=str(x)
            if any(k in x.lower() for k in terms):
                out.append(x)
for x in sorted(set(out)):
    if len(x)<500:
        print(x)
