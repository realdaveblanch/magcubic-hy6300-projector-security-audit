from loguru import logger
logger.remove()
from pathlib import Path
import hashlib, json, re, sys, zipfile
from collections import Counter
from androguard.core.apk import APK
from androguard.core.dex import DEX

if len(sys.argv)<3:
    print('usage: scan_apk_static.py OUTDIR APK...')
    raise SystemExit(2)
outdir=Path(sys.argv[1]);outdir.mkdir(parents=True,exist_ok=True)
files=[Path(x) for x in sys.argv[2:]]
url_re=re.compile(r'https?://[^\s"\'<>\\)\]}]+',re.I)
ip_re=re.compile(r'(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?!\d)')
interesting_re=re.compile(r'(?i)(hotacksu|\bsu\b|\bsh\b|pm install|pm enable|pm disable|packageinstaller|installpackage|deletepackage|runtime\.exec|processbuilder|/system/bin|/system/xbin|/data/local|screenrecord|screencap|input tap|input swipe|proxy|socks5?|vpn|tunnel|relay|websocket|mqtt|download|update|ota|boot_completed|imei|androidid|android_id|mac address|serialno|location|gps|shell|root|chmod|chown|mount|dd if=|busybox|frida|xposed|magisk|exploit|loadlibrary|system\.load|dexclassloader|pathclassloader|inmemoryclassloader|write_secure_settings|settings\$secure|systemproperties|factory|resolution|density|overclock|cpu|ddr|frequency|hdmi|edid|cvbs|keystone)')

def get_strings_zip(path):
    c=Counter()
    with zipfile.ZipFile(path) as z:
        for n in z.namelist():
            try:data=z.read(n)
            except Exception:continue
            for m in re.finditer(rb'[ -~]{4,}',data):
                c[m.group(0).decode('utf-8','replace')]+=1
            for m in re.finditer(rb'(?:[ -~]\x00){4,}',data):
                c[m.group(0).decode('utf-16le','replace')]+=1
    return c

def dex_strings(path):
    vals=[]
    with zipfile.ZipFile(path) as z:
        for n in z.namelist():
            if not n.endswith('.dex'):continue
            try:
                d=DEX(z.read(n))
                for x in d.get_strings():
                    if isinstance(x,bytes):x=x.decode('utf-8','replace')
                    vals.append(str(x))
            except Exception:pass
    return vals

def component_info(a):
    res={}
    for kind,getter in [('activities',a.get_activities),('services',a.get_services),('receivers',a.get_receivers),('providers',a.get_providers)]:
        singular={'activities':'activity','services':'service','receivers':'receiver','providers':'provider'}[kind]
        arr=[]
        try:names=getter() or []
        except Exception:names=[]
        for name in names:
            try:
                filters=a.get_intent_filters(singular,name)
            except Exception:filters={}
            arr.append({'name':name,'exported':a.get_attribute_value(singular,'exported',name=name),'permission':a.get_attribute_value(singular,'permission',name=name),'process':a.get_attribute_value(singular,'process',name=name),'intent_filters':filters})
        res[kind]=arr
    return res

report=[]
for f in files:
    try:
        a=APK(str(f))
        raw=f.read_bytes()
        zstrings=set(get_strings_zip(f).keys())
        dstrings=set(dex_strings(f))
        allstrings=zstrings|dstrings
        urls=sorted({x.rstrip('.,;') for s in allstrings for x in url_re.findall(s)})
        ips=sorted({x for s in allstrings for x in ip_re.findall(s)})
        interesting=sorted({s.strip()[:500] for s in allstrings if interesting_re.search(s) and s.strip()})
        rec={
            'file':str(f),'sha256':hashlib.sha256(raw).hexdigest(),'package':a.get_package(),'versionName':a.get_androidversion_name(),'versionCode':a.get_androidversion_code(),'sharedUserId':a.get_attribute_value('manifest','sharedUserId'),
            'permissions':list(a.get_permissions() or []),'components':component_info(a),'urls':urls,'ips':ips,'interesting_strings':interesting[:1200],
        }
        report.append(rec)
    except Exception as e:
        report.append({'file':str(f),'error':repr(e)})
(outdir/'static-report.json').write_text(json.dumps(report,indent=2,ensure_ascii=False),encoding='utf-8')
with (outdir/'static-summary.txt').open('w',encoding='utf-8') as w:
    for r in report:
        w.write(f"===== {Path(r['file']).name} =====\n")
        if 'error' in r:w.write('ERROR '+r['error']+'\n\n');continue
        w.write(f"package={r['package']} version={r['versionName']} code={r['versionCode']} sha256={r['sha256']} sharedUserId={r.get('sharedUserId')}\n")
        w.write('permissions:\n'+'\n'.join('  '+x for x in r['permissions'])+'\n')
        for kind in ['activities','services','receivers','providers']:
            w.write(kind+':\n')
            for c in r['components'][kind]:
                actions=[]
                try:
                    for x in c.get('intent_filters',{}).get('action',[]):actions.append(str(x))
                except Exception:pass
                w.write(f"  {c['name']} exported={c['exported']} permission={c['permission']} process={c['process']} actions={actions}\n")
        w.write('urls:\n'+'\n'.join('  '+x for x in r['urls'])+'\n')
        w.write('ips:\n'+'\n'.join('  '+x for x in r['ips'])+'\n')
        w.write('interesting strings:\n'+'\n'.join('  '+x for x in r['interesting_strings'][:500])+'\n\n')
print(outdir/'static-summary.txt')

