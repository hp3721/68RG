"""Stage TG1CMM A14 package members as data. Reuse the verified Linux disk."""
import json
from pathlib import Path
import zipfile

from stock_recovery import ARCHIVE, BUILD, FAMILY, ROOT, SOURCE, check, digest, transfer


def main():
    archive = ROOT/'US'/SOURCE
    target = ROOT/'tmp/a14'
    target.mkdir(exist_ok=True)
    inventory = json.loads((ROOT/'analysis/inventory.json').read_text(encoding='utf-8'))
    base = inventory['US/'+SOURCE]
    package = base['packages'][FAMILY]
    check(base['sha256'] == ARCHIVE, 'Unexpected archive reference')
    manifest = []
    with zipfile.ZipFile(archive) as z, z.open(package['path']) as stream:
        for entry in package['entries']:
            name, section = entry['name'], entry['section']
            check(entry['version'] == BUILD and section in {'NAVIHVOS','NAVILRFS','NAVIQRFS'}
                  and name == Path(name).name and ':' not in name, 'Unexpected entry')
            if name == 'Linux_rfs.img':
                path = ROOT/'tmp/linux'/Path(SOURCE).stem/FAMILY/name
            elif name in ('QNX_rfs.img', 'hvImage_abl_emmc.img', 'bzImage'):
                path = target/name
            else:
                path = target/(section+'_'+name+'.bin')
            if path.exists():
                check(digest(path) == entry['sha256'], f'Existing file differs {name}')
            else:
                stream.seek(entry['offset'])
                with path.open('xb') as output:
                    transfer(stream, entry['size'], entry['sha256'], output)
            manifest.append({**entry, 'file': path.relative_to(ROOT).as_posix()})
            print(section, name, entry['size'], flush=True)
    (target/'members.json').write_text(json.dumps(manifest, indent=2)+'\n', encoding='utf-8')


if __name__ == '__main__':
    main()
