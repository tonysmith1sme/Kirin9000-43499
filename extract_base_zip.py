"""Safely extract the base ZIP to a fresh directory; zipfile verifies entry CRCs."""
from pathlib import Path, PurePosixPath
import shutil
import stat
import zipfile

source = Path('update_full_base.zip').resolve()
out = Path('BASE整理/update_full_base').resolve()
if out.exists():
    raise ValueError('Output already exists: %s' % out)
with zipfile.ZipFile(source) as z:
    names = set()
    for i in z.infolist():
        p = PurePosixPath(i.filename)
        if (p.is_absolute() or '..' in p.parts or '\\' in i.filename
                or ':' in i.filename or not p.parts):
            raise ValueError('Unsafe ZIP path: %s' % i.filename)
        key = i.filename.casefold().rstrip('/')
        if key in names or stat.S_ISLNK(i.external_attr >> 16):
            raise ValueError('Duplicate path or symlink: %s' % i.filename)
        names.add(key)
    if shutil.disk_usage(source.parent).free < sum(i.file_size for i in z.infolist()) + 1024**3:
        raise ValueError('Insufficient disk space')
    out.mkdir(parents=True)
    for i in z.infolist():
        target = out.joinpath(*PurePosixPath(i.filename).parts)
        if i.is_dir():
            target.mkdir(parents=True, exist_ok=True)
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        partial = target.with_name(target.name + '.partial')
        print('Extracting %s (%d bytes)' % (i.filename, i.file_size), flush=True)
        with z.open(i) as src, partial.open('xb') as dst:
            shutil.copyfileobj(src, dst, 4 * 1024 * 1024)
        if partial.stat().st_size != i.file_size:
            raise ValueError('Extracted length mismatch')
        partial.rename(target)
print('ZIP extraction completed; all entry CRCs passed.', flush=True)
