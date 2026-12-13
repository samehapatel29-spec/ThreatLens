from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from backend.predict import predict_url


app = FastAPI(
    title="ThreatLens API",
    description="AI-powered phishing URL detection system",
    version="1.0.0"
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


# Health check
@app.get("/")
def home():
    return {
        "message": "ThreatLens API is running!"
    }


# URL analysis endpoint
@app.post("/analyze")
def analyze_url(request: URLRequest):

    try:
        result = predict_url(request.url)

        return result

    except FileNotFoundError as error:
        raise HTTPException(
            status_code=503,
            detail=str(error)
        )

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