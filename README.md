# 피싱 웹사이트 탐지 (Phishing Website Detection)

**📊 대시보드 바로 열기:** https://fishoutlaw.github.io/Phishing-Website-Detection/extensions/auth_metrics/results/dashboard.html

URL과 웹페이지에서 뽑은 16가지 특징으로 피싱 사이트를 가려내는 머신러닝 프로젝트입니다.
결정 트리, 랜덤 포레스트, MLP, XGBoost, 오토인코더, SVM 여섯 가지 모델을 학습하고 정확도를 비교합니다.
우리 팀은 여기에 두 가지 확장을 더했습니다. 사용자 인증 평가 지표(FAR, FRR, EER)로 모델을 다시 평가하고 차단 기준을 조절하는 대시보드(확장안 1)와, 회피 공격에 강한 탐지기(확장안 2)입니다.

> 이 저장소는 컴퓨터보안 과목 팀 프로젝트("AI 기반 보안 시스템 재현 및 확장")를 위해
> [gangeshbaskerr/Phishing-Website-Detection](https://github.com/gangeshbaskerr/Phishing-Website-Detection)을 포크한 것입니다.
> 원본 영어 README는 [README_original.md](README_original.md)에 그대로 두었습니다.

## 진행 상황

| 단계 | 상태 | 문서 |
|---|---|---|
| 원본 재현 | 완료 (2026-11-29) | [원본 실행 보고서](reports/original_run_report.md) ([PDF](reports/original_run_report.pdf)) |
| 확장안 1: 인증 지표 평가 + 차단 기준 대시보드 | 완료 (2026-12-01) | [확장안 1 보고서](reports/extension_report.md), [코드 설명](extensions/auth_metrics/README.md) |
| 확장안 2: 공격 대응 피싱 URL 탐지 | 완료 (2026-12-02) | [코드와 결과](extensions/adversarial/README.md) |

## 문서 바로가기

| 문서 | 설명 |
|---|---|
| 📄 [원본 실행 보고서 (웹)](reports/original_run_report.md) | GitHub에서 바로 읽는 보고서. 그래프와 앱 화면 포함 |
| 📕 [원본 실행 보고서 (PDF)](reports/original_run_report.pdf) | 같은 내용의 PDF (10쪽). 내려받거나 인쇄용 |
| 📓 [실행된 노트북](reports/original_run_executed.ipynb) | 재현 실행의 노트북 출력 전체 |
| 📄 [확장안 1 보고서](reports/extension_report.md) | FAR·FRR·EER 평가 결과, 운영점 비교, 대시보드 설명 |
| 📊 [차단 기준 대시보드 (온라인)](https://fishoutlaw.github.io/Phishing-Website-Detection/extensions/auth_metrics/results/dashboard.html) | 슬라이더로 차단 기준을 바꾸는 대시보드. 브라우저에서 바로 열림 ([HTML 파일](extensions/auth_metrics/results/dashboard.html)) |
| 🧪 [확장안 1 코드 설명](extensions/auth_metrics/README.md) | 확장안 1 실행 방법과 파일 설명 |
| 🛡️ [확장안 2 설명](extensions/adversarial/README.md) | 회피 공격 실험과 개선 탐지기의 코드, 실행 방법, 결과 |
| 🖼️ [결과 그림 모음](reports/images/) | 원본 재현 그래프·화면과 대시보드 화면 |
| 📜 [원본 영어 README](README_original.md) | 원작자가 쓴 README 원문 |

## 한눈에 보기

- **데이터**: URL 10,000개 (정상 5,000개, 피싱 5,000개), 특징 16개
- **최고 성능 (재현)**: MLP 테스트 정확도 86.1%, XGBoost 85.9%
- **결과를 보여 주는 방식**: 학습 노트북은 모델별 정확도 출력, 비교 표 1개, 그래프 4장을 보여 줍니다.
  웹 앱(`app.py`, Streamlit)은 URL 하나를 넣으면 "피싱" 또는 "안전" 한 줄만 표시합니다.
  확률, 판단 근거, 대시보드는 없습니다.

<p align="center"><img src="reports/images/app_02_github_repo.png" width="520" alt="Streamlit 앱 실행 화면"></p>

## 폴더 구조

```
├── DataFiles/
│   ├── 1.Benign_list_big_final.csv   정상 URL 원본 목록 (약 35,000개, UNB ISCX-URL-2016)
│   ├── 2.online-valid.csv            피싱 URL 원본 목록 (14,858개, PhishTank)
│   ├── 3.legitimate.csv              정상 URL 5,000개에서 뽑은 특징
│   ├── 4.phishing.csv                피싱 URL 5,000개에서 뽑은 특징
│   └── 5.urldata.csv                 3번과 4번을 합친 학습용 데이터 (10,000행)
├── URL Feature Extraction.ipynb      URL에서 특징을 뽑는 노트북
├── URLFeatureExtraction.py           위 노트북의 .py 버전
├── Phishing Website Detection_Models & Training.ipynb   모델 학습과 비교 (메인 노트북)
├── XGBoostClassifier.pickle.dat      메인 노트북이 저장한 XGBoost 모델
├── mlp_model.pkl                     app.py가 쓰는 MLP 모델 (만든 코드는 저장소에 없음)
├── app.py                            Streamlit 웹 앱
├── Phishing_detection_app/           Flutter 앱 코드 일부 (파일이 빠져 있어 빌드 불가)
├── Phishing Website Detection.pdf    원작자 팀의 발표 자료
├── requirements.txt                  app.py용 패키지 목록 (원본 그대로)
├── extensions/                       우리 팀 확장
│   ├── auth_metrics/                 확장안 1: 인증 지표 평가와 차단 기준 대시보드 (results/에 dashboard.html)
│   └── adversarial/                  확장안 2: 회피 공격 실험과 공격 대응 탐지기
├── reports/                          우리 팀 보고서 (마크다운, PDF), 그림, 실행된 노트북
├── index.html                        GitHub Pages 첫 화면 (대시보드로 이동)
└── README_original.md                원본 영어 README
```

## 특징 16개

라벨은 `0 = 정상`, `1 = 피싱`입니다. 특징 값은 대부분 0 또는 1이고, `URL_Depth`만 숫자입니다.

| 구분 | 특징 | 값이 1이 되는 경우 |
|---|---|---|
| 주소 | `Have_IP` | URL 문자열 전체가 IP 주소일 때 |
| 주소 | `Have_At` | URL에 `@`가 있을 때 |
| 주소 | `URL_Length` | URL 길이가 54자 이상일 때 |
| 주소 | `URL_Depth` | (숫자) 경로를 `/`로 나눈 단계 수 |
| 주소 | `Redirection` | `//`가 앞쪽 프로토콜 부분 말고 또 나올 때 |
| 주소 | `https_Domain` | 도메인 부분에 `https` 글자가 들어 있을 때 |
| 주소 | `TinyURL` | bit.ly 같은 단축 URL 서비스일 때 |
| 주소 | `Prefix/Suffix` | 도메인에 `-`가 있을 때 |
| 도메인 | `DNS_Record` | WHOIS 정보를 찾지 못할 때 |
| 도메인 | `Web_Traffic` | Alexa 순위가 100,000위 안일 때 (원본 설명과 반대로 구현됨) |
| 도메인 | `Domain_Age` | 도메인 등록 기간(생성~만료)이 6개월 미만일 때 |
| 도메인 | `Domain_End` | 만료까지 6개월 이상 남았을 때 |
| HTML/JS | `iFrame` | 페이지를 받지 못했을 때 (정규식 오류로 페이지를 받으면 거의 항상 0) |
| HTML/JS | `Mouse_Over` | 페이지를 받지 못했거나, `<script>` 안에 `onmouseover`가 있을 때 |
| HTML/JS | `Right_Click` | 페이지를 받지 못했거나, 우클릭 차단 코드(`event.button==2`)가 없을 때 |
| HTML/JS | `Web_Forwards` | 리다이렉트가 3번 이상일 때 |

## 모델과 결과

메인 노트북을 시드 0으로 고정해 다시 실행한 결과입니다. 원본 노트북에 남아 있던 값도 함께 적었습니다.

| 모델 | 주요 설정 | Train (재현) | Test (재현) | Test (원본) |
|---|---|---|---|---|
| Decision Tree | `max_depth=5` | 0.813 | 0.815 | 0.820 |
| Random Forest | `max_depth=5` | 0.819 | 0.818 | 0.824 |
| MLP | 은닉층 100-100-100, `alpha=0.001` | 0.867 | **0.861** | 0.858 |
| XGBoost | `learning_rate=0.4`, `max_depth=7` | 0.868 | 0.859 | 0.858 |
| SVM | 선형 커널, `C=1.0` | 0.802 | 0.801 | 0.806 |
| Autoencoder | 50 epoch | 0.148 | 0.149 | 0.001 |

오토인코더의 "정확도"는 입력을 다시 만들어 내는 재구성 정확도라서 분류 성능으로 볼 수 없습니다.
데이터 분할은 80:20 (`random_state=12`)입니다. 자세한 내용은 [원본 실행 보고서](reports/original_run_report.md)에 있습니다.

## 실행 방법

### 1. 패키지 설치

원본 `requirements.txt`에는 xgboost, pandas 등이 빠져 있어서 아래처럼 직접 설치합니다.

```bash
pip install pandas numpy scikit-learn xgboost matplotlib seaborn tensorflow jupyter streamlit requests
```

Python 3.13, pandas 3.1, scikit-learn 1.9, xgboost 3.4, TensorFlow 2.21 (Keras 3)에서 동작을 확인했습니다.

### 2. 학습 노트북

```bash
jupyter notebook "Phishing Website Detection_Models & Training.ipynb"
```

저장소 루트에서 열고 전체 실행(Run All)을 누르면 30초 정도 걸립니다. 실행이 끝나면 `XGBoostClassifier.pickle.dat`가 새로 저장됩니다.
명령줄에서 한 번에 돌리려면 다음과 같이 합니다.

```bash
jupyter nbconvert --to notebook --execute "Phishing Website Detection_Models & Training.ipynb" --output executed.ipynb
```

### 3. 웹 앱

```bash
streamlit run app.py
```

브라우저에서 http://localhost:8501 을 엽니다.

> ⚠️ 원본 앱에는 알려진 문제가 있습니다. 결과 라벨이 반대로 표시되고, 코드에 다른 사람의 외부 API 키(RapidAPI)가 들어 있어 실행할 때 그 키로 요청을 보냅니다.
> 자세한 내용은 [보고서 6장](reports/original_run_report.md#6-웹-앱-실행-결과)을 보세요.

### 4. 확장안 1: 인증 지표 평가와 대시보드

```bash
pip install -r extensions/auth_metrics/requirements.txt
python extensions/auth_metrics/reproduce.py      # 시드 5개로 재현 (약 1분 20초)
python extensions/auth_metrics/ext2_scores.py    # (선택) 확장안 2 탐지기 점수, 공격 전/후 (약 10초)
python extensions/auth_metrics/auth_metrics.py   # FAR·FRR·EER 계산 + 대시보드 생성 (약 15초)
```

`ext2_scores.py`를 돌리려면 `pip install -r extensions/adversarial/requirements.txt`도 필요합니다.

결과는 `extensions/auth_metrics/results/`에 저장됩니다. `extensions/auth_metrics/results/dashboard.html`을 브라우저로 열면 인터넷 없이도 대시보드가 동작합니다. 같은 대시보드를 [GitHub Pages](https://fishoutlaw.github.io/Phishing-Website-Detection/)에서도 볼 수 있습니다.
자세한 내용은 [extensions/auth_metrics/README.md](extensions/auth_metrics/README.md)를 보세요.

<p align="center"><img src="reports/images/extension_dashboard_security.png" width="640" alt="차단 기준 대시보드 화면"></p>

### 5. 특징 추출 노트북

`URL Feature Extraction.ipynb`는 지금 다시 돌릴 수 없습니다. 웹 트래픽 특징에 쓰는 Alexa 서비스가 2022년에 종료되었고, `whois` import도 주석 처리되어 있습니다.
그래서 학습에는 저장소에 들어 있는 `DataFiles/5.urldata.csv`를 그대로 사용합니다.

## 원본에서 바꾼 점

- 메인 노트북: 하드코딩된 `E:\` 데이터 경로를 상대 경로로 바꾸고, 시드를 0으로 고정하고, 최신 pandas에서 에러가 나는 `data0.corr()`를 `data0.corr(numeric_only=True)`로 고쳤습니다.
- README를 한국어로 새로 쓰고, 원본은 `README_original.md`로 옮겼습니다.
- `reports/` 폴더에 원본 실행 보고서(마크다운과 PDF), 그림, 실행된 노트북을 추가했습니다.
- `extensions/` 폴더에 확장안 두 개를 추가했습니다. 원본 코드는 건드리지 않았습니다.

## 출처

- 원본 저장소: [gangeshbaskerr/Phishing-Website-Detection](https://github.com/gangeshbaskerr/Phishing-Website-Detection) (2024년 3월)
- 노트북 안의 데이터 경로 이름으로 보아, 학습 및 특징 추출 코드는 공개 프로젝트
  [shreyagopal/Phishing-Website-Detection-by-Machine-Learning-Techniques](https://github.com/shreyagopal/Phishing-Website-Detection-by-Machine-Learning-Techniques) (2020년)를 바탕으로 한 것으로 보입니다.
- 데이터: [UNB ISCX-URL-2016](https://www.unb.ca/cic/datasets/url-2016.html) (정상 URL), [PhishTank](https://www.phishtank.com/) (피싱 URL)

## 확장안 1: 인증 지표 평가와 차단 기준 대시보드

원본은 정확도 하나로만 모델을 비교하지만, 정확도로는 피싱을 얼마나 통과시키는지와 정상 사이트를 얼마나 막는지를 따로 볼 수 없습니다.
그래서 정상 사이트를 정당한 사용자, 피싱 사이트를 공격자로 보고 사용자 인증 평가 지표(FAR, FRR, EER)로 모델을 다시 평가하고, 차단 기준을 직접 조절하는 대시보드를 만들었습니다.

- **기본 기준의 허점:** 정확도 85.9%인 XGBoost도 기본 기준(0.5)에서는 피싱 사이트의 20.4%를 통과시키고(FAR), 정상 사이트의 7.5%를 차단합니다(FRR).
- **보안과 사용성의 맞교환:** 피싱 통과를 5% 이하로 낮추려면 정상 사이트의 54.2%를 차단해야 합니다. 대시보드에서 이 기준을 슬라이더로 바꿔 볼 수 있습니다.
- **확장안 2와 연결:** 확장안 2의 공격을 원본 모델과 확장안 2 탐지기에 적용해 대시보드에서 "공격 전/후"를 바꿔 볼 수 있습니다. 공격은 FAR만 올리고 기준을 낮춰도 잘 돌아오지 않습니다. 원본 모델은 공격 후 피싱의 97% 이상을 통과시켜서, 공격 내성은 확장안 2처럼 특징과 학습을 바꿔야 얻을 수 있습니다.

| 모델 | 정확도 | F1 | FAR (피싱 통과) | FRR (정상 차단) | EER |
|---|---|---|---|---|---|
| **XGBoost** | 85.9% | 0.853 | 20.4% | 7.5% | **15.4%** |
| MLP | 86.1% | 0.854 | 20.1% | 7.5% | 16.1% |
| Random Forest | 81.8% | 0.787 | 34.3% | 1.2% | 19.8% |
| SVM (linear) | 80.1% | 0.764 | 37.2% | 1.7% | 20.5% |
| Decision Tree | 81.5% | 0.783 | 34.7% | 1.5% | 21.2% |

테스트 URL 2,000개, 기준 0.5에서 잰 값입니다. EER은 기준과 상관없이 FAR = FRR이 되는 점의 오류율이라 모델끼리 비교할 때 씁니다.
결과와 해석은 [확장안 1 보고서](reports/extension_report.md), 코드와 실행 방법은 [extensions/auth_metrics/README.md](extensions/auth_metrics/README.md)에 있습니다.

## 확장안 2: 공격 대응 피싱 URL 탐지

원본은 고정된 테스트셋의 정확도만 보고하지만, 실제 피싱범은 탐지기를 통과할 때까지 URL을 고칩니다.
그래서 원본 모델을 회피 공격으로 시험하고, 공격에 더 강한 탐지기를 만들었습니다.

- **원본의 허점:** 공격자가 공짜로 바꿀 수 있는 특징만 바꿔도 XGBoost의 피싱 탐지율이 80%에서 1개 변경 시 30%, 3개 변경 시 0.3%로 떨어집니다.
  데이터의 정상 URL이 모두 54자 이상이라, 모델이 "긴 URL = 정상"으로 학습했기 때문입니다.
- **개선:** 호스트 중심의 숫자형 URL 특징 23개와 경로 불변 증강으로, 정확도와 공격 내성을 함께 높였습니다.

| 탐지기 | 정확도 | F1 | 재현율 | 공격 시 탐지율 |
|---|---|---|---|---|
| 원본 URL 특징 | 78.1% | 0.767 | 67.7% | 20.1% |
| **개선 (확장안 2)** | **89.8%** | **0.910** | **97.7%** | **46.4%** |

같은 URL, 같은 XGBoost 설정, 같은 URL 수정 공격으로 비교했고, 호스트 단위로 나눈 5개 분할의 평균입니다.
코드와 실행 방법, 자세한 결과는 [extensions/adversarial/README.md](extensions/adversarial/README.md)에 있습니다.
