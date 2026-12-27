# 보이스피싱 탐지 서버 (하이브리드)

통화 녹음 파일을 분석해 보이스피싱 여부를 판정하는 파이썬 서버.

```
[안드로이드 앱]                         [이 서버]
기본 전화앱으로 녹음한 파일 선택
   └ multipart 업로드 ──> POST /detect ──> CLOVA Speech 장문 STT (한국어)
                                          └> KLUE RoBERTa 모델 (피싱 확률)
                                          └> 키워드 룰 (안전계좌 등 가산점)
                                          └> 최종 = min(1, 모델확률 + 키워드)
   <── JSON {is_phishing, final_prob...} ──┘
```

라벨: **0 = 정상, 1 = 보이스피싱**

## 왜 하이브리드인가
KLUE RoBERTa 모델은 문맥은 잘 보지만 '안전계좌'·'원격제어' 같은
결정적 단어를 놓칠 때가 있다. 키워드 룰로 이런 단어가 나오면 가산점을 줘서
모델이 애매하게 판단해도 놓치지 않게 한다. (`keywords.py`)
- 강한 키워드(안전계좌, 원격제어, 대포통장...) +0.30~0.35
- 중간 키워드(검찰청, 금융감독원, 수사관...) +0.15~0.20
- 약한 키워드(계좌, 이체...) 단독이면 무시, 2개 이상일 때만 소량 가산
- 가산점 상한 0.6

## STT는 왜 서버에서 CLOVA로?
- 안드로이드 내장 SpeechRecognizer는 실시간 마이크 전용 → 녹음 "파일"을 못 읽음
- Whisper는 한국어 환각이 심함
- CLOVA Speech 장문은 한국어 특화 + 1분 이상 + 화자분리 지원
- 파일을 서버로 한 번 보내 STT+탐지를 한 곳에서 처리 → 앱은 업로드/결과만

## 폴더 구조
```
voicephishing_server/
├── server.py          # 메인 서버
├── keywords.py        # 키워드 룰
├── requirements.txt
├── README.md
└── model/             # 업로드한 KLUE RoBERTa 모델 (zip 압축 푼 것)
    ├── config.json
    ├── model.safetensors
    ├── tokenizer.json
    └── tokenizer_config.json
```

## 실행
```bash
pip install -r requirements.txt

# CLOVA Speech 장문 키 (콘솔에서 발급한 값)
export CLOVA_SECRET_KEY="여기에_secret_key"
export CLOVA_INVOKE_URL="여기에_invoke_url"   # 예: https://clovaspeech-gw.ncloud.com/external/v1/xxxx/yyyy

python server.py    # http://0.0.0.0:8000
```

상태 확인: 브라우저로 http://localhost:8000/ → clova_configured: true 면 키 인식됨.

## API

### POST /detect  (메인)
오디오 파일 업로드 → STT + 하이브리드 탐지
```bash
curl -X POST http://localhost:8000/detect -F "file=@call.m4a"
```

### POST /predict-text
이미 텍스트가 있을 때
```bash
curl -X POST http://localhost:8000/predict-text \
  -H "Content-Type: application/json" \
  -d '{"text":"검찰청 수사관입니다 안전계좌로 이체하세요"}'
```

### 응답 형식 (공통)
```json
{
  "is_phishing": true,
  "final_prob": 1.0,
  "model_prob": 1.0,
  "keyword_bonus": 0.6,
  "matched_keywords": ["안전계좌", "검찰청", "수사관"],
  "text": "검찰청 수사관입니다 안전계좌로 이체하세요"
}
```

임계값(THRESHOLD)·키워드 가산점은 server.py / keywords.py 상단에서 조정.

## 안드로이드 연동 (capstone 앱)
비어있던 VishingDetectionActivity.processAudioFile() 에 파일 업로드를 붙이면 된다.
Retrofit 멀티파트 예시:

```kotlin
interface DetectApi {
    @Multipart
    @POST("detect")
    suspend fun detect(@Part file: MultipartBody.Part): DetectResponse
}

data class DetectResponse(
    val is_phishing: Boolean,
    val final_prob: Float,
    val model_prob: Float,
    val keyword_bonus: Float,
    val matched_keywords: List<String>,
    val text: String
)

// 파일 업로드
val bytes = contentResolver.openInputStream(uri)!!.readBytes()
val body = bytes.toRequestBody("audio/*".toMediaTypeOrNull())
val part = MultipartBody.Part.createFormData("file", "call.m4a", body)
val result = api.detect(part)
```

- 에뮬레이터에서 로컬 서버: baseUrl = http://10.0.2.2:8000/
- 실제 폰 + 같은 와이파이: http://<PC내부IP>:8000/
- HTTP(평문) 통신 시 network_security_config 로 cleartext 허용 필요

## 보안 주의
- 업로드 zip 의 api_keys.properties 에 Gemini/Groq 키가 실제 값으로 노출됨 → 둘 다 재발급할 것
- CLOVA 키도 코드에 하드코딩하지 말고 환경변수로 (이 서버는 그렇게 처리)

## 한계
- 모델 학습 데이터 한계로 "엄마 폰고장" 식 메신저피싱, 뉴스 속 피싱 언급 등은
  오탐/미탐 가능. 키워드 룰이 일부 보완하지만 완벽하지 않음 → 데이터 보강 권장
