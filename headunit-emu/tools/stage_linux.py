"""Read every regular A14 Linux file in one pass into a flat, non-executable pack."""
import json
from pathlib import Path
import subprocess

from projection import ROOT, SEVEN
from stock_recovery import BUILD, check, digest

DIR = ROOT/'tmp/a14'


def main():
    member, = [m for m in json.loads((DIR/'members.json').read_text()) if m['name']=='Linux_rfs.img']
    image = ROOT/member['file']
    check(member['version']==BUILD and digest(image)==member['sha256'], 'Check the staged Linux disk')
    listing = subprocess.check_output([SEVEN,'l','-ba','-slt','-sccUTF-8',str(image)]).decode('utf8')
    catalog = []
    paths = []
    pos = 0
    for block in listing.replace('\r\n','\n').strip().split('\n\n'):
        row = dict(line.split(' = ',1) for line in block.splitlines() if ' = ' in line)
        path = row['Path']
        kind = {'-':'file', 'd':'dir', 'l':'symlink'}[row['Mode'][0]]
        item = dict(path='/'+path.replace('\\','/'), inode=int(row['iNode']),
                    size=int(row['Size'] or 0), kind=kind)
        if kind=='file':
            paths.append(path)
            item['offset']=pos
            pos += item['size']
        if kind=='symlink':
            item['link']=row['Symbolic Link']
        catalog.append(item)
    check(len(set(paths))==len(paths) and len(paths)>0, 'Ambiguous paths')
    names = DIR/'linux-paths.txt'
    names.write_text('\n'.join(paths)+'\n', encoding='utf-8')
    pack = DIR/'linux.pack'
    with pack.open('xb') as out:
        result=subprocess.run([SEVEN,'x','-so','-bb1','-bso2','-bsp0','-sccUTF-8','-scsUTF-8',
                               '-spd','-ssc',str(image),'@'+str(names)],
                              stdout=out, stderr=subprocess.PIPE, check=True)
    log = result.stderr.decode('utf-8')
    (DIR/'linux-extraction.log').write_text(log, encoding='utf-8')
    actual = [s[2:] for s in log.splitlines() if s.startswith('- ')]
    check(len(actual)==len(paths), f'Extraction count mismatch {len(actual)} vs {len(paths)}')
    for i,(a,b) in enumerate(zip(paths,actual)):
        check(a==b, f'Extraction order mismatch {i}: {a!r} vs {b!r}')
    check(pack.stat().st_size==pos, 'Pack size mismatch')
    summary = dict(build=BUILD, disk_sha256=member['sha256'], pack_sha256=digest(pack),
                   regular_files=len(paths), bytes=pos)
    print(summary)
    (DIR/'linux.json').write_text(json.dumps(dict(**summary,entries=catalog),ensure_ascii=False),
                                  encoding='utf-8')


if __name__=='__main__':
    main()
