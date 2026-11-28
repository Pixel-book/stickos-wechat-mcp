import hashlib
import pathlib
import re
import shutil
import stat
import sys
import zipfile


def install(archive, destination):
    expected = 'db367d897829f22c4198ce1094143c9d467bd6ee7dfabc44ba6f02056b24f8b1'
    with archive.open('rb') as handle:
        if hashlib.file_digest(handle, 'sha256').hexdigest() != expected:
            raise SystemExit('The archive must match the official qpdf 12.4.2 Linux x86_64 SHA-256')

    destination.mkdir(parents=True)
    (destination / 'bin').mkdir()
    (destination / 'lib').mkdir()
    with zipfile.ZipFile(archive) as bundle:
        for entry in bundle.infolist():
            name = entry.filename
            if name != 'bin/qpdf' and not re.fullmatch(r'lib/lib[a-zA-Z0-9_-]+\.so(?:\.[0-9]+)*', name):
                continue
            path = destination / name
            if stat.S_ISLNK(entry.external_attr >> 16):
                target = bundle.read(entry).decode('ascii')
                if not re.fullmatch(r'lib[a-zA-Z0-9_-]+\.so(?:\.[0-9]+)*', target):
                    raise SystemExit('The qpdf library link must remain in the library directory')
                path.symlink_to(target)
            else:
                with bundle.open(entry) as source, path.open('xb') as output:
                    shutil.copyfileobj(source, output)
                path.chmod(0o755 if name == 'bin/qpdf' else 0o644)


if __name__ == '__main__':
    if len(sys.argv) != 3:
        raise SystemExit('Usage: install-wechat-qpdf.py OFFICIAL_ZIP NEW_RUNTIME_DIRECTORY')
    install(pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]))
