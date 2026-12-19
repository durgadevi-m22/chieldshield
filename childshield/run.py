"""One-command launcher for CHILDSHIELD."""
from __future__ import annotations

import os
import uvicorn


if __name__ == "__main__":
    host = os.environ.get("CHILDSHIELD_HOST", "127.0.0.1")
    port = int(os.environ.get("CHILDSHIELD_PORT", "8000"))
    print(f"Starting CHILDSHIELD at http://{host}:{port}")
    uvicorn.run("app.main:app", host=host, port=port, reload=False)
