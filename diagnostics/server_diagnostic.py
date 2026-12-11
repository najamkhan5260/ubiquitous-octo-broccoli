import sys
import socketserver
import traceback
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

original_serve = socketserver.BaseServer.serve_forever
original_shutdown = socketserver.BaseServer.shutdown

def monitored_shutdown(self, *args, **kwargs):
    print("\n=== SHUTDOWN METHOD CALLED ===", flush=True)
    traceback.print_stack()
    return original_shutdown(self, *args, **kwargs)

def monitored_serve(self, *args, **kwargs):
    print("\n=== SERVER LOOP STARTED ===", flush=True)
    try:
        return original_serve(self, *args, **kwargs)
    finally:
        print("\n=== SERVER LOOP EXITED ===", flush=True)
        traceback.print_stack()

socketserver.BaseServer.shutdown = monitored_shutdown
socketserver.BaseServer.serve_forever = monitored_serve

from app import app

print("CYBERSHIELD IMPORTED", flush=True)
app.run(host="127.0.0.1", port=5000, debug=False, use_reloader=False)
print("CYBERSHIELD SERVER EXITED", flush=True)
