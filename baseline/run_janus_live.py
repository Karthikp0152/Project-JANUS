"""Start Janus Live on loopback only, with a fresh operator key for the control actions.

The key is printed once. Set JANUS_OPERATOR_KEY to keep the same one across restarts.
"""
import os
import secrets

import uvicorn

from janus_live import create_app

PORT = 8767


def main() -> None:
    key = os.environ.get("JANUS_OPERATOR_KEY") or secrets.token_urlsafe(9)
    print()
    print(f"Open this operator URL: http://127.0.0.1:{PORT}/#key={key}")
    print(flush=True)
    uvicorn.run(create_app(operator_key=key), host="127.0.0.1", port=PORT, log_level="warning")


if __name__ == "__main__":
    main()
