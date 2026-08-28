# backend/main.py
# Minimal FastAPI backend for URL phishing detection.
# No database, no Flask, no ML model downloads required.

import os
import logging

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.routes.extension import router as extension_router

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)

HOST = os.getenv("HOST", "127.0.0.1")
PORT = int(os.getenv("PORT", "8001"))

app = FastAPI(
    title="URL Phishing Detector API",
    description="Minimal URL phishing detection backend for browser extension.",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        f"http://127.0.0.1:{PORT}",
        f"http://localhost:{PORT}",
        "null",
    ],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(extension_router, prefix="/api")


@app.get("/health", tags=["System"])
async def health_check():
    return {
        "status":  "online",
        "service": "url-phishing-detector",
        "version": "1.0.0",
    }


@app.get("/", tags=["System"])
async def root():
    return {
        "message": "URL Phishing Detector API is running.",
        "docs":    f"http://127.0.0.1:{PORT}/docs",
        "health":  f"http://127.0.0.1:{PORT}/health",
    }
