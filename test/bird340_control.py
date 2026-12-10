"""Cross-check rbird's Unix control socket against upstream BIRD 3.4.0.

Run: unshare -Urn python3 test/bird340_control.py target/debug/rbird /path/to/bird /path/to/birdcl
"""

import pathlib
import signal
import subprocess
import sys
import tempfile
import time


def check_server(daemon, client, config, socket):
    child = subprocess.Popen([daemon, '-f', '-c', config, '-s', socket])
    try:
        deadline = time.monotonic() + 3
        while not socket.is_socket():
            if child.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError(f'{daemon} did not start its control socket')
            time.sleep(0.02)
        status = subprocess.run([*client, '-s', socket, 'show', 'status'],
                                capture_output=True, text=True, timeout=3)
        assert status.returncode == 0, status
        assert 'Router ID is 192.0.2.42' in status.stdout, status
        assert 'Daemon is up and running' in status.stdout, status
        failure = subprocess.run([*client, '-s', socket, 'not_a_real_command'],
                                 capture_output=True, text=True, timeout=3)
        assert failure.returncode == 1, failure
        print(f'{daemon.name} server / {client[0].name} client: status and command error passed')
    finally:
        if child.poll() is None:
            child.send_signal(signal.SIGINT)
        try:
            child.wait(timeout=4)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()
            raise


def main():
    rust, bird, birdcl = [pathlib.Path(arg).resolve(strict=True) for arg in sys.argv[1:]]
    version = subprocess.run([bird, '--version'], capture_output=True, text=True, check=True)
    assert (version.stdout + version.stderr).strip() == 'BIRD version 3.4.0', version
    with tempfile.TemporaryDirectory(prefix='rbird-oracle-') as directory:
        root = pathlib.Path(directory)
        config = root / 'bird.conf'
        config.write_text('router id 192.0.2.42;\nprotocol device {}\n')
        check_server(rust, [birdcl], config, root / 'rust.ctl')
        check_server(bird, [rust, 'birdc'], config, root / 'upstream.ctl')


if __name__ == '__main__':
    main()
