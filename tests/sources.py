"""Compare offline Cargo source files with pinned archives without extracting."""
import hashlib
from pathlib import Path
import re
import stat
import tarfile
import tomllib


def require(ok):
    if not ok:
        raise ValueError("source check refused")


def regular(path):
    m = path.lstat()
    require(stat.S_ISREG(m.st_mode) and m.st_nlink == 1 and m.st_size <= 32 << 20)
    return m.st_size


def verify(root, archive, checksum):
    require(stat.S_ISDIR(root.lstat().st_mode))
    regular(archive)
    seen = set()
    total = 0
    with archive.open("rb") as f:
        require(hashlib.file_digest(f,"sha256").hexdigest() == checksum)
        f.seek(0)
        with tarfile.open(fileobj=f,mode="r|gz") as tar:
            for member in tar:
                path = Path(member.name)
                require(member.isfile() and len(path.parts) in range(2,40)
                        and path.parts[0] == root.name and ".." not in path.parts)
                local = root.parent/path
                require(local not in seen and len(seen)<20000)
                seen.add(local)
                total += member.size
                require(total <= 128 << 20 and member.size >= 0)
                for parent in local.parents:
                    if parent == root:
                        break
                    require(stat.S_ISDIR(parent.lstat().st_mode))
                require(regular(local)==member.size)
                with local.open("rb") as source, tar.extractfile(member) as item:
                    while chunk := item.read(65536):
                        require(source.read(len(chunk))==chunk)
                    require(not source.read(1))
    # Cargo writes a marker after unpacking. No other extra file is accepted.
    dirs = [root]
    visited = 0
    while dirs:
        for path in dirs.pop().iterdir():
            visited += 1
            require(visited <= 30000)
            if stat.S_ISDIR(path.lstat().st_mode):
                dirs.append(path)
            elif path == root/".cargo-ok":
                require(regular(path)<=128)
            else:
                require(path in seen)
                seen.remove(path)
    require(not seen)
    return total


def controls():
    root = Path("fixture")
    root.mkdir()
    path = root/"lib.rs"
    path.write_bytes(b"abc")
    archive = Path("control.tar.gz")
    with tarfile.open(archive,"w:gz") as tar:
        tar.add(path)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    require(verify(root,archive,digest)==3)
    for label in ("X73 modified extracted bytes","X74 undeclared file",
                  "X75 symlink substitution","X76 wrong archive digest"):
        if label.startswith("X73"):
            path.write_bytes(b"abd")
        elif label.startswith("X74"):
            (root/"extra").touch()
        elif label.startswith("X75"):
            path.rename("original")
            path.symlink_to("../original")
        else:
            digest = "0"*64
        try:
            verify(root,archive,digest)
        except ValueError:
            print(label)
        else:
            raise AssertionError(label)
        path.unlink()
        path.write_bytes(b"abc")
        (root/"extra").unlink(missing_ok=True)


require(Path.cwd()==Path("/tmp") and Path("/lock").is_file())
controls()
packages = tomllib.loads(Path("/lock").read_text())["package"]
total = count = 0
for package in packages:
    if package["name"]=="aevr" and "source" not in package:
        continue
    require(package["source"]=="registry+https://github.com/rust-lang/crates.io-index")
    name = package["name"]+"-"+package["version"]
    require(re.fullmatch("[A-Za-z0-9_+.-]{1,150}",name) and name[0].isalnum())
    total += verify(Path("/src")/name, Path("/cache")/(name+".crate"), package["checksum"])
    count += 1
require(count == len(packages)-1 and count>0)
print("X77 matched registry packages and extracted bytes",count,total)
