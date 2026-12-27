"""
보이스피싱 탐지 서버 (하이브리드)

흐름:
  안드로이드 앱이 통화 녹음 파일을 업로드
    → CLOVA Speech 장문 STT 로 텍스트 변환 (한국어 특화)
    → KLUE RoBERTa 모델로 피싱 확률 계산
    → 키워드 룰로 가산점 (안전계좌 등 결정적 단어 보강)
    → 최종 확률 = min(1.0, 모델확률 + 키워드가산점)
    → JSON 반환

엔드포인트:
  GET  /                상태 확인
  POST /predict-text    이미 텍스트가 있을 때 (앱에서 STT 한 경우 등)
  POST /detect          오디오 파일 업로드 → STT + 탐지 (메인)

라벨: 0=정상, 1=보이스피싱 (모델 테스트로 확인)

실행:
  pip install -r requirements.txt
  export CLOVA_SECRET_KEY="발급받은_secret_key"
  export CLOVA_INVOKE_URL="발급받은_invoke_url"
  python server.py
"""

import os
import re
import json
import requests
import torch
from fastapi import FastAPI, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from transformers import AutoTokenizer, AutoModelForSequenceClassification

from keywords import keyword_bonus

# ===== 설정 =====
MODEL_DIR = "model"
PHISHING_LABEL = 1
THRESHOLD = 0.5
MAX_LEN = 512

# CLOVA Speech 장문 STT (환경변수로 주입 — 키를 코드에 박지 말 것)
CLOVA_SECRET_KEY = os.environ.get("CLOVA_SECRET_KEY", "")
CLOVA_INVOKE_URL = os.environ.get("CLOVA_INVOKE_URL", "")

# ===== 모델 로드 (시작 시 1회) =====
print("KLUE RoBERTa 모델 로딩 중...")
device = "cuda" if torch.cuda.is_available() else "cpu"
tokenizer = AutoTokenizer.from_pretrained(MODEL_DIR)
model = AutoModelForSequenceClassification.from_pretrained(MODEL_DIR).to(device)
model.eval()
print(f"로딩 완료 (device={device})")

# ===== FastAPI =====
app = FastAPI(title="보이스피싱 탐지 서버 (하이브리드)")
app.add_middleware(
    CORSMiddleware, allow_origins=["*"],
    allow_methods=["*"], allow_headers=["*"],
)


# ===== 응답 모델 =====
class DetectResult(BaseModel):
    is_phishing: bool          # 최종 피싱 여부 (위험도 50% 이상)
    risk_level: str            # 위험 단계: 안전 / 주의 / 경고 / 위험
    final_prob: float          # 최종 위험도 (0~1)
    model_prob: float          # 모델만의 피싱 확률
    keyword_bonus: float       # 키워드 가산점
    matched_keywords: list     # 걸린 키워드 목록
    text: str                  # STT 결과 텍스트 (오디오일 때)


class TextRequest(BaseModel):
    text: str


# ===== 하이브리드 판정 =====
def clean_for_model(text: str) -> str:
    """
    모델 입력용 전처리.
    이 KLUE 모델은 구두점(. ? ! ,)이 있으면 피싱을 정상으로 잘못 판단하는
    특성이 있어, CLOVA STT 가 붙여주는 구두점을 제거하고 공백을 정리한다.
    (키워드 매칭에는 원문을 그대로 쓴다.)
    """
    t = re.sub(r"[.?!,]", " ", text)
    t = re.sub(r"\s+", " ", t).strip()
    return t


@torch.no_grad()
def _score_one(text: str) -> float:
    """단일 텍스트(청크)의 피싱 확률."""
    cleaned = clean_for_model(text)
    if not cleaned:
        return 0.0
    inputs = tokenizer(
        cleaned, return_tensors="pt", truncation=True, max_length=MAX_LEN
    ).to(device)
    probs = torch.softmax(model(**inputs).logits, dim=-1)[0]
    return float(probs[PHISHING_LABEL])


def model_prob(text: str) -> float:
    """
    통화를 어절 단위 청크로 쪼개 각각 점수를 매긴 뒤,
    '피싱 청크의 비율'을 최종 점수로 사용한다.

    max 방식은 통화 중 한 토막만 피싱처럼 들려도 전체를 피싱으로 판정해
    장난전화 등에서 오탐이 심했다. 진짜 피싱은 통화 전반이 피싱 발화라
    비율이 높고, 장난전화는 한두 토막만 튀어 비율이 낮다.
    """
    words = clean_for_model(text).split()
    if len(words) <= 25:
        return _score_one(text)

    # 25어절씩, 절반 겹치게(13칸 이동) 슬라이딩
    step = 13
    size = 25
    chunks = [" ".join(words[i:i + size]) for i in range(0, len(words), step)]
    scores = [_score_one(c) for c in chunks if c.strip()]
    if not scores:
        return 0.0

    # 피싱(0.5 이상)인 청크의 비율
    phishing_ratio = sum(1 for s in scores if s >= 0.5) / len(scores)
    return phishing_ratio


def risk_level_of(prob: float) -> str:
    """위험도 점수를 4단계로 변환. 경계: 0.5 / 0.7 / 0.85"""
    if prob >= 0.85:
        return "위험"
    elif prob >= 0.70:
        return "경고"
    elif prob >= 0.50:
        return "주의"
    else:
        return "정상"


def hybrid_detect(text: str) -> DetectResult:
    mp = model_prob(text)
    kb, matched = keyword_bonus(text)
    final = min(1.0, mp + kb)
    return DetectResult(
        is_phishing=final >= THRESHOLD,
        risk_level=risk_level_of(final),
        final_prob=round(final, 4),
        model_prob=round(mp, 4),
        keyword_bonus=round(kb, 4),
        matched_keywords=matched,
        text=text,
    )


# ===== CLOVA Speech 장문 STT =====
def clova_stt(audio_bytes: bytes, filename: str) -> str:

    if not CLOVA_SECRET_KEY or not CLOVA_INVOKE_URL:
        raise RuntimeError("CLOVA_SECRET_KEY / CLOVA_INVOKE_URL 환경변수가 설정되지 않았습니다.")

    url = f"{CLOVA_INVOKE_URL}/recognizer/upload"
    params = {
        "language": "ko-KR",
        "completion": "sync",
        "diarization": {"enable": False},
        "wordAlignment": True,
        "fullText": True,
    }
    headers = {"X-CLOVASPEECH-API-KEY": CLOVA_SECRET_KEY}
    files = {
        "media": (filename, audio_bytes),
        "params": (None, json.dumps(params), "application/json"),
    }
    resp = requests.post(url, headers=headers, files=files, timeout=120)
    if resp.status_code != 200:
        print("===== CLOVA 응답 코드:", resp.status_code)
        print("===== CLOVA 응답 본문:", resp.text)
    resp.raise_for_status()
    data = resp.json()
    return data.get("text", "").strip()



# ===== 엔드포인트 =====
@app.get("/")
def health():
    return {
        "status": "ok",
        "model": "KLUE RoBERTa (hybrid + keywords)",
        "clova_configured": bool(CLOVA_SECRET_KEY and CLOVA_INVOKE_URL),
    }


@app.post("/predict-text", response_model=DetectResult)
def predict_text(req: TextRequest):
    """이미 텍스트가 있을 때 바로 탐지."""
    return hybrid_detect(req.text)


@app.post("/detect", response_model=DetectResult)
async def detect(file: UploadFile = File(...)):
    """오디오 파일 업로드 → CLOVA STT → 하이브리드 탐지 (메인 엔드포인트)."""
    audio_bytes = await file.read()
    text = clova_stt(audio_bytes, file.filename or "audio.m4a")
    if not text:
        return DetectResult(
            is_phishing=False, risk_level="정상", final_prob=0.0,
            model_prob=0.0, keyword_bonus=0.0, matched_keywords=[],
            text="(음성 인식 결과가 비어 있습니다)",
        )
    return hybrid_detect(text)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)