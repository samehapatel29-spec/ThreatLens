import uuid
from contextlib import asynccontextmanager
from typing import List, Optional

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from backend.predict import predict_url, load_model, get_model_version
from backend.reason_mapping import generate_reasons


@asynccontextmanager
async def lifespan(app):
    # Load the model once at application startup instead of per request.
    try:
        load_model()
    except Exception as error:
        # Do not crash the service: a per-request failure still returns UNKNOWN.
        print(f"[ThreatLens] Model not loaded at startup: {error}")

    yield


app = FastAPI(
    title="ThreatLens API",
    description="AI-powered phishing URL detection system",
    version="1.0.0",
    lifespan=lifespan
)


# Allow frontend to communicate with backend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Restrict this before production
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


# Request format
class URLRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)


# Canonical contract response (Android-first architecture).
class AnalyzeResponse(BaseModel):
    request_id: str
    verdict: str
    score: Optional[float] = None
    model_version: str
    reasons: List[dict]


# Health check
@app.get("/")
def home():
    return {
        "message": "ThreatLens API is running!"
    }


# Canonical analysis endpoint (frozen contract).
@app.post("/api/v1/analyze", response_model=AnalyzeResponse)
def analyze_url_v1(request: URLRequest):

    request_id = uuid.uuid4().hex

    try:
        result = predict_url(request.url)

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    except Exception:
        # Fail-safe: never fail open on an unexpected server error.
        return AnalyzeResponse(
            request_id=request_id,
            verdict="UNKNOWN",
            score=None,
            model_version=get_model_version(),
            reasons=generate_reasons({}, verdict="UNKNOWN")
        )

    return AnalyzeResponse(
        request_id=request_id,
        verdict=result["verdict"],
        score=result["score"],
        model_version=result["model_version"],
        reasons=result["reasons"]
    )


# Legacy analysis endpoint kept for the existing web frontend / extension.
@app.post("/analyze")
def analyze_url(request: URLRequest):

    try:
        result = predict_url(request.url)

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="An internal error occurred during URL analysis."
        )

    # Legacy clients only understand "Phishing" / "No threat detected" and must
    # never fail open, so an unverified result is surfaced as a service error.
    if result["verdict"] == "UNKNOWN":
        raise HTTPException(
            status_code=503,
            detail="This link could not be verified right now."
        )

    return result
