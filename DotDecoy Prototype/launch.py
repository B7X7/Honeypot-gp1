from pathlib import Path
import json, os, runpy
root=Path(__file__).resolve().parent
os.chdir(root)
import socket
with socket.socket() as probe:
    try:
        probe.bind(("127.0.0.1",8000))
    except OSError:
        raise SystemExit("Port 8000 is busy. Stop the running dashboard before starting this copy.")
path=root/'opencanary.conf'
if path.exists():
    config=json.loads(path.read_text(encoding='utf8'))
    if config.get('http.enabled') and config.get('http.skindir')!=str(root/'decoy_web'):
        config['http.skindir']=str(root/'decoy_web')
        path.write_text(json.dumps(config,indent=2),encoding='utf8')
runpy.run_path('app.py',run_name='__main__')

