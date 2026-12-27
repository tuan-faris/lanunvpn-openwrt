#!/usr/bin/env python3
"""Build a reproducible OpenWrt tar/gzip IPK. No target CPU code is embedded."""
from pathlib import Path
import io, tarfile, gzip, hashlib
root=Path(__file__).resolve().parent.parent
out=root/'dist';out.mkdir(exist_ok=True)
def archive(files):
    raw=io.BytesIO()
    with tarfile.open(fileobj=raw,mode='w',format=tarfile.USTAR_FORMAT) as t:
        for name, data, mode in sorted(files,key=lambda x: (x[0]!="debian-binary",x[0])):
            i=tarfile.TarInfo('./'+name);i.size=len(data);i.mode=mode;i.uid=i.gid=0;i.uname=i.gname='root';i.mtime=0;t.addfile(i,io.BytesIO(data))
    return gzip.compress(raw.getvalue(),compresslevel=9,mtime=0)
def file(path,dest,mode):return (dest,path.read_bytes(),mode)
data=[]
for f in sorted((root/'lib').iterdir()):
    if f.is_file():data.append(file(f,'usr/libexec/lanunvpn-independent/'+f.name,0o700))
for f in sorted((root/'init').iterdir()):
    if f.is_file():data.append(file(f,'etc/init.d/'+f.name,0o755))
for f in sorted((root/'www').rglob('*')):
    if f.is_file():data.append(file(f,'usr/share/lanunvpn/www/'+str(f.relative_to(root/'www')),0o755 if f.name=='api' else 0o644))
ctrl=(root/'packaging/control').read_bytes()+f'Installed-Size: {sum(len(x[1]) for x in data)}\n'.encode()
control=[('control',ctrl,0o644)]+[file(root/'packaging'/n,n,0o755) for n in ('preinst','postinst','prerm')]
artifact=archive([('debian-binary',b'2.0\n',0o644),('control.tar.gz',archive(control),0o644),('data.tar.gz',archive(data),0o644)])
path=out/'lanunvpn-router_5.6.9-1_all.ipk';path.write_bytes(artifact)
sha=hashlib.sha256(artifact).hexdigest();(out/'SHA256SUMS').write_text(f'{sha}  {path.name}\n');print(f'{path.name} {len(artifact)} bytes SHA256 {sha}')
