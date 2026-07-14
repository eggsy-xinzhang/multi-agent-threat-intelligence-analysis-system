from dotenv import load_dotenv

load_dotenv()

from fastapi import FastAPI

from app.api.routes import router

app = FastAPI(title="OSINT Agent API", version="0.1.0")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


app.include_router(router, prefix="/api/v1")
