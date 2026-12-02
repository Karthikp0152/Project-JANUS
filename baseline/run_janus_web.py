"""Start the offline replay server on loopback only."""
import uvicorn

if __name__ == "__main__":
    uvicorn.run("janus_web:app", host="127.0.0.1", port=8766)
