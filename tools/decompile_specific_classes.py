from loguru import logger
logger.remove()
from androguard.misc import AnalyzeAPK
from androguard.decompiler.decompile import DvMethod
from pathlib import Path
import sys
p=sys.argv[1]
out=Path(sys.argv[2]);out.mkdir(parents=True,exist_ok=True)
classes=sys.argv[3:]
a,d,dx=AnalyzeAPK(p)
for cn in classes:
    ca=dx.get_class_analysis(cn)
    if not ca:
        print('missing',cn);continue
    chunks=[]
    for ma in ca.get_methods():
        try:
            dv=DvMethod(ma);dv.process();src=dv.get_source()
        except Exception as e:
            src='// ERROR '+repr(e)
        chunks.append('// METHOD '+str(ma).replace('\n',' ')+'\n'+src)
    fn=cn.strip('L;').replace('/','.').replace('$','_')+'.java.txt'
    (out/fn).write_text('\n\n'.join(chunks),encoding='utf8',errors='replace')
    print(fn)
