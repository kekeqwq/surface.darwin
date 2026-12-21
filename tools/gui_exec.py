"""Observe actual subprocess arguments in the isolated board GUI builder without changing its commands."""
import json
import os
import runpy
import sys
from pathlib import Path


def main():
    script = Path(sys.argv[1]).resolve(strict=True)
    if script.name != 'build-sp11-gui-hid.py' or script.parent.parent != Path.cwd():
        raise ValueError('expected the GUI workspace')
    sys.argv = [str(script)]
    with Path('build/commands.jsonl').open('w') as log:
        def observe(event, args):
            if event != 'subprocess.Popen':
                return
            exe, argv, cwd, _ = args
            if Path(exe).name == 'git':
                raise ValueError('unexpected GUI source checkout')
            if '-c' in argv or Path(exe).name == 'llvm-objcopy':
                log.write(json.dumps({'cwd': str(cwd or Path.cwd()), 'args': list(map(os.fspath, argv))})+'\n')
                log.flush()
        sys.addaudithook(observe)
        runpy.run_path(str(script), run_name='__main__')


if __name__ == '__main__':
    main()
