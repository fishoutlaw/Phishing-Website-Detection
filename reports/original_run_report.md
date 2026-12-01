# 원본 실행 보고서: Phishing Website Detection

- **대상**: [gangeshbaskerr/Phishing-Website-Detection](https://github.com/gangeshbaskerr/Phishing-Website-Detection) (커밋 `be501e8`, 2024-03-27, 커밋 1개)
- **작업 저장소**: 이 포크 (실행 시점에 원본과 파일이 완전히 같음을 확인)
- **실행일**: 2026-11-29
- **목표**: 원본을 최소한만 고쳐 실행하고, 어떤 결과가 어떤 형태로 나오는지 확인하기
- **PDF 버전**: [original_run_report.pdf](original_run_report.pdf) (그림 포함, 내려받아 볼 수 있음)

## 1. 요약

1. 메인 노트북은 **세 군데만 고치면** (데이터 경로, 시드 고정, `corr` 한 줄) 끝까지 실행되고 30초 정도 걸립니다.
2. 재현 정확도는 **MLP 86.1%, XGBoost 85.9%** 로 원본(둘 다 85.8%)과 거의 같습니다.
3. 결과는 **`print` 정확도 출력, 비교 표 1개, 그래프 4장**으로만 나옵니다. 정밀도, 재현율, 혼동 행렬, ROC 같은 보안 평가 지표는 없습니다.
4. 웹 앱(`app.py`)은 **Streamlit 한 페이지**이고, URL을 넣으면 빨간색 "피싱" 또는 초록색 "안전" 박스 하나만 보여 줍니다. **대시보드는 없습니다.**
5. 앱은 **라벨이 반대로 표시**되고 특징 순서도 학습 때와 달라서, 정상 URL에 피싱 경고가 뜨고 피싱처럼 보이는 URL은 "안전"으로 나옵니다.

## 2. 실행 환경

| 항목 | 버전 |
|---|---|
| Python | 3.13 |
| pandas / NumPy | 3.1.1 / 2.5.5 |
| scikit-learn | 1.9.1 |
| xgboost | 3.4.1 |
| TensorFlow / Keras | 2.21.0 / 3.15.1 |
| matplotlib / seaborn | 3.11.2 / 0.13.2 |
| Streamlit | 1.67.0 |
| 실행 장소 | 리눅스 클라우드 컨테이너 (GPU 없음) |

원본 노트북은 Python 3.10, Windows 환경에서 실행된 기록이 남아 있습니다.

## 3. 원본 구성

| 파일 | 역할 | 이번 실행 |
|---|---|---|
| `Phishing Website Detection_Models & Training.ipynb` | 데이터 확인, 6개 모델 학습, 정확도 비교, XGBoost 저장 | 실행함 |
| `URL Feature Extraction.ipynb`, `URLFeatureExtraction.py` | URL 목록에서 16개 특징 추출 | 실행 불가 (아래 참고) |
| `DataFiles/5.urldata.csv` | 학습용 특징 데이터 10,000행 | 사용 |
| `XGBoostClassifier.pickle.dat` | 노트북이 저장하는 XGBoost 모델 | 노트북이 다시 저장 |
| `mlp_model.pkl` | app.py가 불러오는 MLP 모델 | 앱에서 사용 |
| `app.py` | Streamlit 웹 앱 | 실행함 |
| `Phishing_detection_app/*.dart` | Flutter 앱 코드 2개 | 빌드 불가 (아래 참고) |

**특징 추출을 다시 돌릴 수 없는 이유**: `Web_Traffic` 특징이 Alexa 순위 API(`data.alexa.com`)를 쓰는데, 이 서비스는 2022년에 종료되었습니다.
또 `URLFeatureExtraction.py`에서 `import whois`가 주석 처리되어 있어 그대로는 실행되지 않습니다. 그래서 저장소에 포함된 `5.urldata.csv`를 그대로 사용했습니다.

**Flutter 앱을 빌드할 수 없는 이유**: `phishing.dart`가 `package:ecell/phishing_detect.dart`의 `check_website_status()`를 호출하는데, 이 파일이 저장소에 없습니다. README에는 앱 스크린샷만 있습니다.

## 4. 실행을 위해 바꾼 것

### 4.1 메인 노트북 (커밋에 포함)

| 셀 | 원본 | 변경 | 이유 |
|---|---|---|---|
| 데이터 불러오기 | `pd.read_csv(r"E:\Phishing-Website-...\DataFiles\5.urldata.csv")` | `pd.read_csv("DataFiles/5.urldata.csv")` | 원작자 PC의 경로가 하드코딩됨 |
| 상관관계 히트맵 | `data0.corr()` | `data0.corr(numeric_only=True)` | pandas 2.0부터 문자열 열(`Domain`)이 있으면 `ValueError` 발생 |
| 첫 셀, 데이터 섞기, 오토인코더 | 시드 없음 | `np.random.seed(0)`, `sample(..., random_state=0)`, `keras.utils.set_random_seed(0)` | 실행할 때마다 결과가 달라지지 않게 고정 |

모델 설정, 데이터 분할(`test_size=0.2`, `random_state=12`), 평가 방식은 바꾸지 않았습니다.
같은 설정으로 두 번 실행해 결과가 똑같이 나오는 것을 확인했습니다.

### 4.2 웹 앱 (실행할 때만 바꿈, 커밋에는 포함하지 않음)

- `web_traffic()` 함수가 코드에 박혀 있는 **다른 사람의 RapidAPI 키**로 SimilarWeb에 요청을 보냅니다. 남의 키를 쓰지 않으려고 실행할 때 이 요청만 막았습니다.
  막으면 원본 코드의 예외 처리 경로(`rank = 1`)를 그대로 타기 때문에, 원본에서 API 호출이 실패했을 때와 똑같이 동작합니다.
- 실행 환경에서 외부 사이트 접속이 일부 막혀 있어서(github.com은 접속 가능), 페이지를 받아 와야 하는 HTML/JS 특징 4개는 접속에 실패하면 원본 코드대로 0이 들어갔습니다.

## 5. 노트북 실행 결과

### 5.1 데이터

- `5.urldata.csv`: 10,000행 × 18열 (`Domain` + 특징 16개 + `Label`)
- 정상 5,000개 (UNB ISCX-URL-2016에서 무작위 추출), 피싱 5,000개 (PhishTank)
- 결측값 없음. `Domain` 열은 학습 전에 삭제
- 특징 16개 조합 중 서로 다른 행은 **771가지뿐**입니다. 대부분 0/1 값이라 같은 특징 벡터가 많이 반복됩니다.
- 정상 URL 5,000개는 **모두 54자 이상**(`URL_Length = 1`)입니다. 피싱 URL은 2,266개가 54자 미만입니다. 그래서 모델이 "짧은 URL = 피싱"을 강하게 학습합니다.

### 5.2 결과가 나오는 형태

노트북이 보여 주는 결과는 아래가 전부입니다.

| 종류 | 내용 |
|---|---|
| 표 | `data0.head()`, `describe()`, 마지막의 모델 비교 표 (모델, Train 정확도, Test 정확도) |
| 텍스트 | 모델마다 `print`로 "Accuracy on training Data / test Data" 두 줄, 오토인코더 학습 로그 50 epoch |
| 그래프 | 특징 히스토그램, 상관관계 히트맵, 결정 트리 특징 중요도, 랜덤 포레스트 특징 중요도 (4장) |
| 파일 | `XGBoostClassifier.pickle.dat` (XGBoost 하나만 저장) |

실제 노트북 화면에서는 아래처럼 보입니다. 모델마다 정확도 두 줄을 출력하고, 마지막에 모든 모델을 모은 표가 나옵니다.

![XGBoost 정확도 출력](images/nb_xgb_print.png)

![모델 비교 표](images/nb_results_table.png)

정밀도(Precision), 재현율(Recall), F1, 혼동 행렬, ROC/AUC, 오탐률(FAR)·미탐률(FRR) 같은 지표는 **전혀 계산하지 않습니다.** 정확도 하나로만 모델을 비교합니다.

### 5.3 정확도

| 모델 | Train (재현) | Test (재현) | Train (원본) | Test (원본) |
|---|---|---|---|---|
| Decision Tree | 0.813 | 0.815 | 0.812 | 0.820 |
| Random Forest | 0.819 | 0.818 | 0.819 | 0.824 |
| MLP | 0.867 | **0.861** | 0.865 | 0.858 |
| XGBoost | 0.868 | 0.859 | 0.867 | 0.858 |
| SVM | 0.802 | 0.801 | 0.800 | 0.806 |
| Autoencoder | 0.148 | 0.149 | 0.002 | 0.001 |

- 원본과 차이는 모두 1%p 이내입니다. 원본은 데이터를 섞을 때 시드가 없어서 학습/테스트 분할이 이번 실행과 다르고, 라이브러리 버전도 다르기 때문입니다.
- 원본 표에는 MLP가 두 번 들어 있습니다. 결과 저장 셀을 두 번 실행한 흔적이고, 이번 실행에서는 한 번만 들어갔습니다.
- 원본에서는 XGBoost를 최고 모델로 골라 저장했지만, 이번 실행에서는 MLP가 0.2%p 높았습니다. 차이가 매우 작아서 사실상 같은 성능입니다.
- 오토인코더 값은 입력을 다시 만들어 내는 **재구성 정확도**라서 피싱 분류 성능이 아닙니다. 원본(0.001)과 값이 다른 것은 Keras 3에서 `accuracy` 계산 방식이 달라졌기 때문으로 보이며, 두 값 모두 의미가 없습니다.
- 원본 README의 "50 epoch로 XGBoost 86.7%" 설명은 사실과 다릅니다. 50 epoch는 오토인코더 설정이고, 86.7%는 XGBoost의 **학습** 정확도입니다.

### 5.4 그래프

**특징 히스토그램**: 거의 모든 특징이 0 또는 1에 몰려 있습니다. `URL_Depth`만 0~20 사이의 값을 가집니다.

![특징 히스토그램](images/1_feature_histograms.png)

**상관관계 히트맵**: `Label`과 가장 강하게 연결된 특징은 `URL_Length`(상관계수 -0.54)와 `Prefix/Suffix`(+0.30)입니다. `iFrame`, `Mouse_Over`, `Web_Forwards`는 서로 강하게 연결되어 있습니다.

![상관관계 히트맵](images/2_correlation_heatmap.png)

**결정 트리 / 랜덤 포레스트 특징 중요도**: 두 모델 모두 `URL_Length`가 0.56~0.63으로 압도적이고, 그다음이 `Prefix/Suffix`, `URL_Depth`입니다. 결정 트리는 16개 특징 중 절반 이상을 거의 쓰지 않습니다.

| 결정 트리 | 랜덤 포레스트 |
|---|---|
| ![결정 트리 특징 중요도](images/3_decision_tree_importance.png) | ![랜덤 포레스트 특징 중요도](images/4_random_forest_importance.png) |

## 6. 웹 앱 실행 결과

### 6.1 화면 구성

`streamlit run app.py`로 실행하면 페이지 하나가 뜹니다. 제목, URL 입력칸, `Check` 버튼이 전부입니다.

![앱 첫 화면](images/app_01_empty.png)

`Check`를 누르면 다음 순서로 진행되고, 화면에는 진행 문구와 결과 박스 하나만 나타납니다.

1. "Extracting features..." : URL에서 특징 16개를 만듭니다. 이때 해당 URL에 실제로 접속해 페이지를 받아 옵니다. 접속에 실패하면 빨간 오류 박스가 뜨지만 예측은 계속 진행합니다.
2. "Predicting..." : `mlp_model.pkl`을 불러와 예측합니다.
3. 결과: 예측값이 0이면 빨간 **"Phishing Alert! This URL is classified as phishing."**, 1이면 초록 **"No Phishing Detected. This URL seems safe."**

확률, 어떤 특징 때문에 그렇게 판단했는지, 검사 기록, 통계 화면은 없습니다.

### 6.2 테스트 결과

| 입력 URL | 실제 성격 | 앱이 만든 특징 (16개) | 모델 출력 | 화면 표시 |
|---|---|---|---|---|
| `https://github.com/gangeshbaskerr/Phishing-Website-Detection/tree/main` | 정상 | `0,0,1,4,0,0,0,0,0,0,0,1,0,0,1,0` | 0 (정상, P(피싱)=0.21) | 🔴 Phishing Alert |
| `http://paypal-account-verify.com/login` | 피싱처럼 만든 가짜 주소 | `0,0,0,1,0,0,0,1,0,0,0,1,0,0,0,0` | 1 (피싱, P=1.00) | 🟢 safe |
| `https://www.google.com` | 정상 | `0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0` | 1 (피싱, P=1.00) | 🟢 safe |

모델은 GitHub 주소를 정상(0)으로, 가짜 PayPal 주소를 피싱(1)으로 맞게 판단했습니다. 그런데 앱이 0을 "피싱", 1을 "안전"으로 **거꾸로 표시**해서 화면에는 반대 결과가 나왔습니다.
구글 주소는 모델 자체가 피싱으로 틀렸는데(짧은 URL이라서), 표시가 뒤집히는 바람에 우연히 "안전"으로 보였습니다.

| 정상 URL → 피싱 경고 | 가짜 PayPal URL → 안전 |
|---|---|
| ![정상 URL에 피싱 경고](images/app_02_github_repo.png) | ![가짜 URL에 안전 표시](images/app_03_paypal_fake.png) |

구글 주소를 넣었을 때의 화면입니다. 실행 환경에서 google.com 접속이 막혀 빨간 오류 박스가 먼저 뜨고, 그래도 예측은 계속 진행되어 "안전"이 표시됩니다.

<p align="center"><img src="images/app_04_google.png" width="60%" alt="구글 주소 결과"></p>

### 6.3 앱은 거의 항상 "안전"이라고 표시함

앱이 실제로 만들 수 있는 특징 조합(`@` 유무, 길이, 깊이 0~8, `-` 유무, 단축 URL 여부, 웹 트래픽 값, 페이지 접속 성공 여부)을 모두 넣어 보면 **576가지 중 6가지만** 모델 출력이 0이 됩니다.
즉 화면에 "Phishing Alert"가 뜨는 경우는 1%뿐이고, 그마저도 모델이 **정상**이라고 판단한 경우입니다. 실제로 피싱으로 판단된 URL은 모두 "안전"으로 표시됩니다.

### 6.4 앱이 학습 데이터와 다르게 특징을 만드는 부분

- **특징 순서가 다릅니다.** 학습 데이터는 `DNS_Record, Web_Traffic, Domain_Age, Domain_End` 순서인데, 앱은 `dns, dns_age, dns_end, web_traffic` 순서로 넣습니다. 웹 트래픽 값이 `Domain_End` 자리에 들어가고 `Web_Traffic` 자리는 항상 0이 됩니다.
- **도메인 특징 3개가 0으로 고정**되어 있습니다 (`dns = dns_age = dns_end = 0`).
- **`import ipaddress`가 빠져 있어** `having_ip()`가 항상 예외로 빠지고 `Have_IP`는 항상 0입니다.
- **웹 트래픽**은 Alexa 대신 SimilarWeb(RapidAPI)을 쓰고, 실패하면 `rank = 1`로 처리해 값이 1이 됩니다. 요청에 타임아웃도 없습니다.
- **사용하는 모델이 다릅니다.** 노트북이 저장하는 것은 XGBoost인데 앱은 `mlp_model.pkl`을 씁니다. 이 MLP 파일을 만든 코드는 저장소에 없습니다.

## 7. 발견한 문제 정리

| 위치 | 문제 | 영향 |
|---|---|---|
| 메인 노트북 | 데이터 경로가 원작자 PC의 `E:\`로 하드코딩 | 그대로는 실행 불가 (수정함) |
| 메인 노트북 | `data0.corr()` | 최신 pandas에서 에러 (수정함) |
| 메인 노트북 | 데이터 섞기에 시드 없음 | 실행할 때마다 결과가 달라짐 (수정함) |
| 메인 노트북 | 정확도만 평가 | 오탐/미탐을 구분할 수 없음 |
| 메인 노트북 | 결과 저장 셀 중복 실행 | 원본 비교 표에 MLP가 두 번 나옴 |
| 메인 노트북 | 오토인코더를 재구성 정확도로 평가 | 분류 성능과 비교할 수 없는 숫자 |
| 특징 추출 | Alexa API 종료, `import whois` 주석 처리 | 특징을 다시 만들 수 없음 |
| 특징 추출 | `Web_Traffic`, `Domain_End` 구현이 주석 설명과 반대 | 특징 의미가 설명과 다름 |
| 특징 추출 | `iFrame` 정규식이 문자 집합 `[...]`으로 작성됨 | 페이지를 받으면 거의 항상 0 |
| 데이터 | 정상 URL이 모두 54자 이상 | 모델이 "짧은 URL = 피싱"을 학습 |
| 데이터 | 서로 다른 특징 행이 771개뿐 | 같은 벡터에 정상/피싱 라벨이 섞여 정확도 상한이 생김 |
| app.py | 예측 0을 "피싱"으로 표시 (라벨 반대) | 결과가 거꾸로 보임 |
| app.py | 특징 순서가 학습과 다름, 도메인 특징 0 고정 | 모델 입력이 학습 데이터와 어긋남 |
| app.py | `import ipaddress` 누락 | `Have_IP`가 항상 0 |
| app.py | 다른 사람의 RapidAPI 키가 코드에 노출 | 보안 문제, 실행할 때마다 남의 키로 요청 |
| app.py | 노트북과 다른 `mlp_model.pkl` 사용 | 앱 모델의 출처를 알 수 없음 |
| requirements.txt | xgboost, pandas, tensorflow 등 누락 | 노트북 실행에 필요한 패키지를 따로 설치해야 함 |
| Flutter 앱 | `phishing_detect.dart` 누락 | 빌드 불가 |
| README | 다른 프로젝트(졸음 운전 탐지) 내용과 이미지가 섞여 있음, 성능 설명 부정확 | 문서를 그대로 믿기 어려움 |

## 8. 다시 실행하는 방법

```bash
pip install pandas numpy scikit-learn xgboost matplotlib seaborn tensorflow jupyter streamlit requests

# 메인 노트북 (저장소 루트에서)
jupyter nbconvert --to notebook --execute "Phishing Website Detection_Models & Training.ipynb" --output executed.ipynb

# 웹 앱
streamlit run app.py
```

이번 실행의 노트북 출력 전체는 [original_run_executed.ipynb](original_run_executed.ipynb)에 저장해 두었습니다.

## 9. 정리

원본은 노트북 세 곳만 고치면 그대로 재현되고, 정확도도 원본과 1%p 안에서 같게 나옵니다.
다만 결과를 보여 주는 방식이 정확도 숫자 하나뿐이라, 피싱 탐지에서 중요한 "피싱을 놓친 비율"과 "정상을 막은 비율"을 알 수 없습니다.
웹 앱도 결과 한 줄만 보여 주고 라벨이 뒤집혀 있어서, 사용자에게 탐지 결과를 제대로 알려 주지 못합니다.
이 두 가지가 우리 팀 확장 작업의 출발점입니다.
